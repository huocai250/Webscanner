"""
基础扫描器类（所有模块继承此类）
Author: 火柴 | GitHub: huocai250

v4.0 改进：
  - 统一 ScanContext 共享会话 / 限速器 / 基线缓存 / 已发现注入点
  - 每个请求自动：作用域校验、限速、礼貌延迟、失败重试
  - 提供 map() 并发助手，供各模块并行测试 payload
  - 基线响应缓存，避免重复抓取首页
"""
import random
import re
import threading
from dataclasses import dataclass, field

import requests
import urllib3
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable, List, Optional
from urllib.parse import urljoin, urlparse

from core.config import MAX_THREADS, ScanConfig, USER_AGENTS
from core.result import ScanResult
from core import evidence as evidence_mod
from core.proxy_pool import ProxyPool
from core.oob import build_oob

# 线程数硬上限见 core.config.MAX_THREADS（入口校验与此处钳制共用）
from core.store import SessionStore
from core.colors import log
from utils.ratelimit import RateLimiter, polite_delay

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


@dataclass
class Snapshot:
    """响应指纹（v14）：各模块共享，避免反复拉同一个 URL。"""
    url: str
    status: int
    length: int
    text: str
    headers: dict = field(default_factory=dict)
    title: str = ""
    digest: str = ""

    def contains(self, needle: str) -> bool:
        return needle.lower() in (self.text or "").lower()


_DIGITS = re.compile(r"\d+")
_SPACES = re.compile(r"\s+")


def normalize_body(text: str, limit: int = 4000) -> str:
    """归一化正文：小写、压缩空白、数字折成 0。

    用于软 404 判定与页面相似度：时间戳/随机 token/计数器
    都会让两个“同一页面”的文本不同，先归一再比。
    """
    text = (text or "")[:limit].lower()
    text = _DIGITS.sub("0", text)
    return _SPACES.sub(" ", text).strip()


def body_similarity(a: str, b: str) -> float:
    """归一化后的快速相似度（0~1）。"""
    import difflib
    return difflib.SequenceMatcher(None, normalize_body(a), normalize_body(b)).quick_ratio()


def make_snapshot(url: str, resp) -> Optional[Snapshot]:
    if resp is None:
        return None
    text = resp.text or ""
    title = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    if m:
        title = m.group(1).strip()[:120]
    import hashlib
    digest = hashlib.md5(normalize_body(text, 8000).encode("utf-8", "replace")).hexdigest()
    return Snapshot(url=url, status=resp.status_code, length=len(text), text=text,
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    title=title, digest=digest)


def build_adapter(cfg: ScanConfig) -> requests.adapters.HTTPAdapter:
    """构造全扫描共享的连接池适配器（P1 性能优化）。

    HTTPAdapter 内部的 urllib3 PoolManager 本身线程安全，同一适配器可
    挂到多个 Session 上共享连接池。此前每个线程会话各建一份
    pool_connections=threads*2 的池子：连接无法跨线程/跨模块复用，
    keep-alive 基本失效，批量目标时反复 TCP/TLS 握手；池子总量还随
    线程数平方膨胀。现在整个 ScanContext 只建一份适配器：
      - pool_connections：不同 host:port 的池子个数（批量扫描多目标）
      - pool_maxsize：单个 host 的最大并发连接数（覆盖线程并发）
      - pool_block=True：池满时等待空闲连接，而非丢弃并新建
        （urllib3 默认会打 "Connection pool is full" 并绕过池子）
    """
    threads = max(1, min(int(getattr(cfg, "threads", 10) or 10), MAX_THREADS))
    return requests.adapters.HTTPAdapter(
        pool_connections=max(16, min(threads * 2, 128)),
        pool_maxsize=max(32, min(threads * 2, 512)),
        pool_block=True,
        max_retries=0,               # 重试逻辑自己处理
    )


def build_session(cfg: ScanConfig,
                  adapter: Optional[requests.adapters.HTTPAdapter] = None
                  ) -> requests.Session:
    """构造一个会话；传入 adapter 时共享其连接池（cookie/header 仍独立）。"""
    session = requests.Session()
    session.verify = cfg.verify_ssl
    session.headers.update({"User-Agent": cfg.user_agent})
    if cfg.cookies:
        session.cookies.update(cfg.cookies)
    if cfg.headers:
        session.headers.update(cfg.headers)
    if cfg.proxy:
        session.proxies = {"http": cfg.proxy, "https": cfg.proxy}
    adapter = adapter if adapter is not None else build_adapter(cfg)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


# 会话级身份头：匿名对照时必须剥掉，否则「未授权」结论不可信
AUTH_HEADER_NAMES = frozenset(
    {"authorization", "cookie", "proxy-authorization"})


def build_anon_session(cfg: ScanConfig,
                       adapter: Optional[requests.adapters.HTTPAdapter] = None
                       ) -> requests.Session:
    """构造「无凭据」会话：不带配置 Cookie、不带任何用户自定义头。

    未授权类检测（docker/k8s/es/jolokia/cms/actuator 等）若用带登录
    Cookie 的主会话去探，成功只能证明「登录后可访问」，报成匿名
    CRITICAL 就是误报；写操作还会借用户身份真去执行。匿名会话只保留
    UA/代理/TLS 设置；用户经 --header 塞的 X-Api-Key 之类自定义头
    同样可能是凭据，一并剥掉（User-Agent 除外）。
    调用方在单次请求里显式传的 headers/cookies（如 JWT 伪造 token、
    Shiro rememberMe 探针）是探针本身，不受影响。
    """
    session = build_session(cfg, adapter=adapter)
    try:
        session.cookies.clear()
    except Exception:
        pass
    custom = {str(k).lower() for k in (cfg.headers or {})}
    for name in list(session.headers.keys()):
        low = name.lower()
        if low in AUTH_HEADER_NAMES or (low in custom and low != "user-agent"):
            session.headers.pop(name, None)
    return session


def _copy_session_state(src: requests.Session, dst: requests.Session) -> None:
    """把主会话的 header/cookie 复制到线程会话（复制而非共享 jar）。"""
    try:
        dst.headers.update(src.headers)
        for c in src.cookies:
            dst.cookies.set(c.name, c.value, domain=c.domain, path=c.path)
    except Exception:
        pass


class ScanContext:
    """在所有模块间共享的运行时上下文。"""

    def __init__(self, config: ScanConfig, result: ScanResult):
        self.config = config
        self.result = result
        # 全上下文共享一份连接池适配器：主会话与所有线程会话共用，
        # 连接可跨线程/跨模块 keep-alive 复用（cookie jar 仍各自独立）。
        self._adapter = build_adapter(config)
        self.session = build_session(config, adapter=self._adapter)
        # 功能 11 代理池（可选）：配了 proxy_pool/proxy_file 才启用，
        # 请求层逐请求轮换（见 BaseScanner._send_once）；未配时为
        # None，行为与单 --proxy 完全一致。健康检查仅在显式开启
        # proxy_health_check 时发探活请求，默认不产生额外流量。
        self.proxy_pool = ProxyPool.from_config(config)
        if self.proxy_pool is not None:
            log("INFO", f"代理池已启用：{len(self.proxy_pool)} 个代理，"
                        f"策略 {self.proxy_pool.strategy}")
            if getattr(config, "proxy_health_check", False):
                stats = self.proxy_pool.health_check(
                    timeout=min(float(getattr(config, "timeout", 10) or 10), 10.0))
                log("INFO", f"代理健康检查：可用 {stats['available']}/"
                            f"{stats['total']}")
        self._proxy_warned = False
        self.limiter = RateLimiter(config.rate)
        self._baseline: dict = {}
        self._baseline_lock = threading.Lock()
        self._scope_warned = set()

        # 爬虫填充、其它模块消费的注入点列表
        # 每项：{"url","method","params"(dict),"source"}
        self.injection_points: List[dict] = []
        self._ip_lock = threading.Lock()
        self._ip_seen = set()

        # 已发现 URL 列表（爬虫实际访问过的同源 URL + API 规范端点，
        # 含 JSON 等非 HTML 资源）。authz 等模块据此选目标：此前只有
        # 带参注入点，/api/users 这类 JSON 接口因爬虫按 Content-Type
        # 跳过登记而永远进不了越权对比集。
        self.discovered_urls: List[str] = []
        self._discovered_seen = set()

        # 指纹识别结果（Fingerprinter 写入，CMSScanner 等消费）
        # 每项：{"name","category","version"}
        self.fingerprints: List[dict] = []
        self._fp_lock = threading.Lock()
        self._fp_seen = set()

        # 幂等路径探测响应缓存（exposure/dirbust/apidocs/templates 共享，避免重复请求）
        self.probe_cache: dict = {}
        # v14: 响应指纹缓存（URL -> Snapshot），全模块共享
        self._snap: dict = {}
        self._snap_lock = threading.Lock()
        self._probe_lock = threading.Lock()

        # HTTP 报文缓冲（v14.2）：请求/响应原始报文，按 URL 反查给报告用
        self.evidence = evidence_mod.EvidenceStore()

        # 软 404 校准（跨模块共享；基于相似度而非精确长度，降低误报/漏报）
        # 结构：{"statuses": set, "samples": [str, ...]} 或 None（无软 404）
        self.soft404 = None
        self._soft404_state = "pending"   # pending -> done
        self._soft404_lock = threading.Lock()

        # 每线程独立会话（cookie 隔离）：PoC 引擎并发执行模板时，
        # 共享 Session 会让一个模板的 Set-Cookie 串到另一个模板的请求里。
        self._tls = threading.local()

        # 会话级战利品仓库（v13）：凭据、令牌、读取的文件、Shell、端点
        self.store = SessionStore()
        # v14: 带外回连信标（--oob-server / --oob-listen）
        self.oob = build_oob(config)

    # ---- 会话 --------------------------------------------------------
    def thread_session(self) -> requests.Session:
        """返回当前线程独占的 requests.Session。

        首次调用时从主会话继承 headers/cookies/代理配置，之后互不干扰。
        """
        local = getattr(self, "_tls", None)
        if local is None:
            local = threading.local()
            self._tls = local
        sess = getattr(local, "session", None)
        if sess is None:
            sess = build_session(self.config,
                                 adapter=getattr(self, "_adapter", None))
            _copy_session_state(self.session, sess)
            local.session = sess
        return sess

    def anon_thread_session(self) -> requests.Session:
        """当前线程独占的无凭据会话（见 build_anon_session）。

        每次取用前清掉服务端此前下发的 Cookie，保证每一轮匿名对照
        都是真匿名（重定向链内部的 Set-Cookie 在同一逻辑请求内保留，
        与浏览器行为一致）。
        """
        local = getattr(self, "_tls", None)
        if local is None:
            local = threading.local()
            self._tls = local
        sess = getattr(local, "anon_session", None)
        if sess is None:
            sess = build_anon_session(self.config,
                                      adapter=getattr(self, "_adapter", None))
            local.anon_session = sess
        try:
            sess.cookies.clear()
        except Exception:
            pass
        return sess

    def close(self):
        """释放共享连接池与 OOB 监听（扫描结束时调用；重复调用安全）。

        此前只关连接池，--oob-listen 的本地信标线程/端口在扫描
        结束后仍挂着（批量扫描时逐目标累积监听）。
        """
        oob = getattr(self, "oob", None)
        if oob is not None:
            try:
                oob.close()
            except Exception:                   # noqa: BLE001
                pass
        adapter = getattr(self, "_adapter", None)
        if adapter is not None:
            try:
                adapter.close()
            except Exception:                   # noqa: BLE001
                pass
            self._adapter = None

    def add_fingerprint(self, name: str, category: str, version: str = ""):
        key = (name, category)
        with self._fp_lock:
            if key in self._fp_seen:
                return
            self._fp_seen.add(key)
            self.fingerprints.append(
                {"name": name, "category": category, "version": version})

    def tech_names(self) -> set:
        with self._fp_lock:
            return {f["name"].lower() for f in self.fingerprints}

    def add_injection_point(self, url: str, method: str, params: dict, source: str):
        key = (url, method.upper(), tuple(sorted(params.keys())))
        with self._ip_lock:
            if key in self._ip_seen:
                return
            self._ip_seen.add(key)
            self.injection_points.append({
                "url": url, "method": method.upper(),
                "params": dict(params), "source": source,
            })

    def add_discovered_url(self, url: str):
        """登记一个已发现（实际访问过或规范声明的）同源 URL，去重保序。"""
        if not url or not isinstance(url, str):
            return
        url = url.split("#")[0]
        with self._ip_lock:
            if url in self._discovered_seen:
                return
            self._discovered_seen.add(url)
            self.discovered_urls.append(url)


# 被动模式只允许的安全方法：其余（POST/PUT/PATCH/DELETE/MOVE/...）
# 一律在框架层拦截，不依赖各模块自觉。
PASSIVE_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# 被动模式下禁止模块显式注入的请求头：伪造 Host/X-Forwarded-Host
# （Host 头注入探针）、任意 Origin（CORS 探针）、显式 Cookie
# （rememberMe/会话固定类探针）都是主动探测，不因方法是 GET 就
# 变成被动。用户经 --header/--cookie 配置的会话级头不在此列
# （那是用户自己的身份，不是探针）；显式 Host 与目标 netloc
# 相同则无注入成分，放行。
PASSIVE_FORBIDDEN_HEADERS = frozenset({
    "origin", "x-forwarded-host", "x-host", "x-forwarded-server",
    "x-original-url", "x-rewrite-url", "forwarded", "cookie",
})

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def follow_redirects_scoped(send, in_scope, method: str, url: str, kwargs,
                            follow: bool = True, max_redirects: int = 10,
                            before_hop=None, on_blocked=None,
                            on_too_many=None):
    """手动逐跳跟随重定向，每跳先过作用域校验。

    send(method, url, kwargs) -> Response 或 None（单跳发送）；
    in_scope(url) -> bool。跳出作用域时不跟随、返回该 3xx 本身；
    跨主机跳转剥掉显式 Authorization/Cookie 头与 cookies/auth；
    301/302/303 把非 GET/HEAD 改成 GET 并丢弃请求体（浏览器惯例），
    307/308 原样重发。返回 (resp, history, cur_method, cur_url,
    cur_kwargs)；首跳就失败时 resp 为 None。

    BaseScanner.request 与 core/login、modules/sqli 的独立会话
    共用这一份逻辑——此前后两者直连 session 自动跟随重定向，
    目标 302 到作用域外也会带着凭据/口令体照样请求。
    """
    history = []
    cur_method, cur_url, cur_kwargs = method, url, kwargs
    resp = None
    for hop in range(max_redirects + 1):
        if hop and before_hop is not None and not before_hop(hop):
            break                          # 如预算耗尽：返回上一跳 3xx
        resp = send(cur_method, cur_url, cur_kwargs)
        if resp is None:
            return None, history, cur_method, cur_url, cur_kwargs
        if not follow or resp.status_code not in REDIRECT_STATUSES:
            break
        headers = getattr(resp, "headers", None) or {}
        location = headers.get("Location") or headers.get("location")
        if not location:
            break
        next_url = urljoin(cur_url, location)
        if not in_scope(next_url):
            if on_blocked is not None:
                on_blocked(next_url)
            break                          # 不跟随，返回 3xx 本身
        if hop >= max_redirects:
            if on_too_many is not None:
                on_too_many(url)
            break
        history.append(resp)
        next_kwargs = dict(cur_kwargs)
        if resp.status_code in (301, 302, 303) \
                and cur_method not in ("GET", "HEAD"):
            cur_method = "GET"
            for key in ("data", "json", "files"):
                next_kwargs.pop(key, None)
            hdrs = dict(next_kwargs.get("headers") or {})
            for name in list(hdrs):
                if name.lower() in ("content-length", "content-type"):
                    hdrs.pop(name, None)
            next_kwargs["headers"] = hdrs or None
        if (urlparse(next_url).hostname or "").lower() != \
                (urlparse(cur_url).hostname or "").lower():
            # 跨主机（scope 允许的子域等）：身份头不外带
            hdrs = dict(next_kwargs.get("headers") or {})
            for name in list(hdrs):
                if name.lower() in AUTH_HEADER_NAMES:
                    hdrs.pop(name, None)
            next_kwargs["headers"] = hdrs or None
            next_kwargs.pop("cookies", None)
            next_kwargs.pop("auth", None)
        cur_url, cur_kwargs = next_url, next_kwargs
    return resp, history, cur_method, cur_url, cur_kwargs


class BaseScanner:
    name = "base"
    # passive=True 的模块在被动模式下仍会运行（非侵入式）
    passive = False

    def __init__(self, ctx: ScanContext):
        self.ctx = ctx
        self.config = ctx.config
        self.result = ctx.result
        self.session = ctx.session
        self.target = self.config.normalized_target().rstrip("/")
        self.timeout = self.config.timeout
        # 线程数统一收敛：0 会让 ThreadPoolExecutor 直接抛错，过大则拖垮本机
        self.threads = max(1, min(int(self.config.threads or 1), MAX_THREADS))

    # ---- 网络层 ------------------------------------------------------
    # 重定向状态码：301/302/303 按浏览器/requests 惯例把非 GET/HEAD
    # 改成 GET 并丢弃请求体；307/308 原样重发。
    _REDIRECT_STATUSES = REDIRECT_STATUSES
    MAX_REDIRECTS = 10

    def _scope_blocked(self, url: str, scope_ports=None) -> bool:
        """url 是否在作用域外（是则记一次 SKIP 日志）。"""
        if self.config.in_scope(url, extra_ports=scope_ports):
            return False
        host = urlparse(url).netloc or url
        if host not in self.ctx._scope_warned:
            self.ctx._scope_warned.add(host)
            log("SKIP", f"跳过作用域外目标: {host}")
        return True

    def _budget_exceeded(self) -> bool:
        budget = getattr(self.config, "max_requests", 0)
        if budget and self.result.request_count >= budget:
            if not getattr(self.ctx, "_budget_warned", False):
                self.ctx._budget_warned = True
                log("WARN", f"已达请求预算上限 {budget}，后续请求将被跳过")
            return True
        return False

    def _send_once(self, session, method: str, url: str, kwargs):
        """单跳发送（限速 + 连接错误重试），返回 Response 或 None。

        功能 11 代理池：启用且调用方未显式传 proxies 时，每次尝试
        （含重试与每个重定向跳）从池中轮换取一个代理注入；连接
        失败记该代理一次失败并换下一个代理重试，成功清零其连续
        失败。池中无可用代理时失败关闭返回 None，绝不退回直连
        （配代理往往正是为了不暴露真实出口）。
        """
        import time
        pool = getattr(self.ctx, "proxy_pool", None)
        use_pool = pool is not None and "proxies" not in kwargs
        attempts = max(1, int(getattr(self.config, "retries", 0) or 0) + 1)
        if use_pool:
            # 代理挂掉时至少给池中每个代理一次机会（上限防失控）
            attempts = max(attempts, min(len(pool), 8))
        for i in range(attempts):
            self.ctx.limiter.wait()
            entry = None
            send_kwargs = kwargs
            if use_pool:
                entry = pool.acquire()
                if entry is None:
                    if not getattr(self.ctx, "_proxy_warned", False):
                        self.ctx._proxy_warned = True
                        log("WARN", "代理池无可用代理（全部冷却/不健康），"
                                    "请求已跳过，不退回直连")
                    return None
                send_kwargs = {**kwargs, "proxies": entry.as_requests_dict()}
            started = time.monotonic()
            try:
                resp = session.request(method, url, **send_kwargs)
            except (requests.ConnectionError, requests.Timeout) as exc:
                # ProxyError 是 ConnectionError 子类，一并在此换代理重试
                if entry is not None:
                    pool.mark_failure(entry, exc)
                if i < attempts - 1:
                    time.sleep(0.3 * (2 ** i))   # 指数退避
                    continue
                return None
            except Exception:
                return None
            if entry is not None:
                pool.mark_success(
                    entry, latency_ms=(time.monotonic() - started) * 1000.0)
            self.result.incr_requests()
            polite_delay(self.config.delay, self.config.jitter)
            return resp
        return None

    def request(self, method: str, url: str, **kwargs) -> Optional[requests.Response]:
        """带作用域校验、限速、礼貌延迟与重试的统一请求入口。

        框架级参数（不透传给 requests）：
          anonymous=True   用无凭据会话发送（未授权对照，见
                           build_anon_session）；单次请求显式传的
                           headers/cookies 仍原样发送（探针本身）。
          scope_ports={..} 本职服务端口白名单（docker 2375/k8s 6443/
                           ports 探测），仅对 host 判定通过的 URL 生效。

        重定向由本层手动跟随、逐跳做作用域（含端口）校验：此前直接
        交给 requests 自动跟随，目标 302 到作用域外主机/端口也会照样
        请求（还带着会话 Cookie）。跳出作用域时不跟随，返回该 3xx
        响应本身；跨主机跳转时剥掉显式 Authorization/Cookie 头。
        """
        method = (method or "GET").upper()
        anonymous = bool(kwargs.pop("anonymous", False))
        scope_ports = kwargs.pop("scope_ports", None)
        if getattr(self.config, "passive", False):
            blocked = None
            if method not in PASSIVE_SAFE_METHODS:
                blocked = f"{method} 请求：只允许 GET/HEAD/OPTIONS"
            else:
                # 显式注入头/显式 Cookie 探针同样不是被动（见
                # PASSIVE_FORBIDDEN_HEADERS）；框架层兜底，模块
                # 忘记守卫也不会把 evil Origin/伪造 Host 发出去。
                hdrs = kwargs.get("headers") or {}
                for name, value in hdrs.items():
                    low = str(name).lower()
                    if low == "host" and str(value).strip().lower() \
                            != urlparse(url).netloc.lower():
                        blocked = f"伪造 Host 头（{value}）"
                        break
                    if low in PASSIVE_FORBIDDEN_HEADERS:
                        blocked = f"显式 {name} 头探针"
                        break
                if blocked is None and kwargs.get("cookies"):
                    blocked = "显式 Cookie 探针"
            if blocked is not None:
                warned = getattr(self.ctx, "_passive_warned", None)
                if warned is None:
                    warned = self.ctx._passive_warned = set()
                key = (self.name, blocked)
                if key not in warned:
                    warned.add(key)
                    log("SKIP", f"被动模式拦截{blocked}"
                                f"（模块 {self.name}）")
                return None
        if self._scope_blocked(url, scope_ports):
            return None
        if self._budget_exceeded():
            return None

        kwargs.setdefault("timeout", self.timeout)
        if self.config.random_agent:
            hdrs = dict(kwargs.get("headers") or {})
            hdrs.setdefault("User-Agent", random.choice(USER_AGENTS))
            kwargs["headers"] = hdrs
        follow = kwargs.pop("allow_redirects", True)
        max_redirects = kwargs.pop("max_redirects", self.MAX_REDIRECTS)
        try:
            max_redirects = max(0, int(max_redirects))
        except (TypeError, ValueError):
            max_redirects = self.MAX_REDIRECTS
        kwargs["allow_redirects"] = False     # 逐跳手动跟随，见上
        session = (self.ctx.anon_thread_session() if anonymous
                   else self.thread_session())

        resp, history, cur_method, cur_url, cur_kwargs = \
            follow_redirects_scoped(
                lambda m, u, kw: self._send_once(session, m, u, kw),
                lambda u: not self._scope_blocked(u, scope_ports),
                method, url, kwargs, follow=follow,
                max_redirects=max_redirects,
                before_hop=lambda hop: not self._budget_exceeded(),
                on_too_many=lambda u: log(
                    "WARN", f"重定向次数超过 {max_redirects}，停止跟随: {u}"))

        if resp is None:
            return None
        if resp.status_code >= 400 and not getattr(resp, "content", None):
            # 部分服务端在 4xx/5xx 后立刻断链，连接池复用会读到空 body，
            # 导致报错型检测全部漏报；用独立连接（Connection: close）重取一次。
            retry_kwargs = dict(cur_kwargs)
            hdrs = dict(retry_kwargs.get("headers") or {})
            hdrs["Connection"] = "close"
            retry_kwargs["headers"] = hdrs
            resp2 = self._send_once(session, cur_method, cur_url, retry_kwargs)
            if resp2 is not None and getattr(resp2, "content", None):
                resp = resp2
        try:
            resp.history = history
        except Exception:
            pass
        # v14.2：记录原始请求/响应，供发现条目附带可复现报文；
        # 原始 URL 与重定向终点 URL 都登记，add() 按任一都能反查。
        try:
            _redact = bool(getattr(self.config, "redact", False))
            req_dump = evidence_mod.dump_request(
                getattr(resp, "request", None), redact_secrets=_redact)
            resp_dump = evidence_mod.dump_response(resp, redact_secrets=_redact)
            self.ctx.evidence.record(cur_method, cur_url, req_dump, resp_dump)
            if cur_url != url:
                self.ctx.evidence.record(method, url, req_dump, resp_dump)
            # 本线程最近一次交换：add() 优先附它（同 URL 并发不串报文）
            self.ctx._tls.last_evidence = (
                (cur_url, url), req_dump, resp_dump)
        except Exception:                       # noqa: BLE001 - 取证失败不影响扫描
            pass
        return resp

    def get(self, url: str, **kwargs) -> Optional[requests.Response]:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, data=None, json=None, **kwargs) -> Optional[requests.Response]:
        return self.request("POST", url, data=data, json=json, **kwargs)

    def put(self, url: str, data=None, **kwargs) -> Optional[requests.Response]:
        return self.request("PUT", url, data=data, **kwargs)

    def patch(self, url: str, data=None, **kwargs) -> Optional[requests.Response]:
        return self.request("PATCH", url, data=data, **kwargs)

    def delete(self, url: str, **kwargs) -> Optional[requests.Response]:
        return self.request("DELETE", url, **kwargs)

    def request_method(self, method: str, url: str, **kwargs) -> Optional[requests.Response]:
        """任意 HTTP 方法（PUT/PATCH/DELETE/HEAD/OPTIONS 等）的统一入口。

        PoC 引擎用它派发模板请求；旧代码只对 POST 走 data、其余方法
        一律 GET，会把 PUT/PATCH/DELETE 模板全部降级成 GET。
        """
        return self.request((method or "GET").upper(), url, **kwargs)

    def thread_session(self) -> requests.Session:
        """当前线程的独立会话（见 ScanContext.thread_session）。"""
        return self.ctx.thread_session()

    # ---- 助手 --------------------------------------------------------
    def url(self, path: str) -> str:
        return f"{self.target}/{path.lstrip('/')}"

    def baseline(self, url: str = None) -> Optional[requests.Response]:
        """获取（并缓存）某 URL 的基线响应，避免重复抓取。"""
        url = url or self.target
        with self.ctx._baseline_lock:
            if url in self.ctx._baseline:
                return self.ctx._baseline[url]
        resp = self.get(url)
        with self.ctx._baseline_lock:
            self.ctx._baseline[url] = resp
        return resp

    def probe_get(self, url: str, **kwargs) -> Optional[requests.Response]:
        """幂等 GET 探测（跨模块共享缓存）。用于批量路径存在性检测，
        避免 exposure/dirbust/apidocs/templates 重复请求同一路径。

        猜测式路径一律走这里，不要用 get() 直连——get() 不受
        被动拦截，猜路径会绕过真被动（此前 sensitive/cms/
        wellknown/sourcecode 等被动模块正是这样泄漏的）。

        被动模式下只回缓存、不发新请求：probe_get 的调用方都是
        「猜一批路径逐个试」的批量探测，与真被动相悖。

        kwargs（anonymous/allow_redirects/headers/cookies 等）
        透传给 get()，并计入缓存键：匿名探测不能复用带凭据
        会话的缓存响应（否则「匿名可访问」结论不可信），
        不跟随重定向的探测也不能复用跟随后的终点响应。
        """
        def _freeze(value):
            if isinstance(value, dict):
                return tuple(sorted((str(k), str(v))
                                    for k, v in value.items()))
            return value

        key = (url, tuple(sorted((k, _freeze(v))
                                  for k, v in kwargs.items())))
        with self.ctx._probe_lock:
            if key in self.ctx.probe_cache:
                return self.ctx.probe_cache[key]
            # 兼容旧键：此前无参 probe_get 以裸 URL 为键缓存
            if not kwargs and url in self.ctx.probe_cache:
                return self.ctx.probe_cache[url]
        if getattr(self.config, "passive", False):
            return None
        resp = self.get(url, **kwargs)
        with self.ctx._probe_lock:
            self.ctx.probe_cache[key] = resp
        return resp

    def calibrate_soft404(self):
        """校准软 404：请求两个几乎必然不存在的随机路径，记录其状态与内容样本。
        跨模块共享，只做一次。基于内容相似度识别软 404（比精确长度更稳健）。"""
        if getattr(self.config, "passive", False):
            return                      # 随机路径探测也是主动探测
        with self.ctx._soft404_lock:
            if self.ctx._soft404_state == "done":
                return
            self.ctx._soft404_state = "done"
        import random, string
        statuses, samples = set(), []
        for _ in range(2):
            rnd = "".join(random.choice(string.ascii_lowercase) for _ in range(12))
            r = self.get(self.url("/wvs404_" + rnd))
            if r is not None:
                statuses.add(r.status_code)
                samples.append((r.text or "")[:2000])
        # 只有当「不存在路径」返回 200/2xx 时才构成软 404 场景
        if any(200 <= s < 300 for s in statuses):
            with self.ctx._soft404_lock:
                self.ctx.soft404 = {"statuses": statuses, "samples": samples}
            from core.colors import log
            log("INFO", f"检测到软 404（不存在路径返回 {statuses}），启用相似度过滤")

    def is_soft404(self, resp) -> bool:
        """判断响应是否疑似软 404。

        v14 改为三重判定：归一化后的文本相似度、长度近似且标题相同。
        时间戳/随机 token 先被 normalize_body 抹平，动态页面不再被当成软 404。
        """
        s = self.ctx.soft404
        # resp 是 requests.Response 时 bool(resp) 等价于 status<400，
        # 404/500 的软 404 样本恰恰要走这里判，不能用真值判存在。
        if resp is None or not s:
            return False
        if resp.status_code not in s["statuses"]:
            return False
        body = resp.text or ""
        title = ""
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        if m:
            title = m.group(1).strip()[:120]
        for sample in s["samples"]:
            if body_similarity(body, sample) > 0.88:
                return True
            if len(body) and abs(len(body) - len(sample)) <= max(32, int(len(sample) * 0.02)):
                if title and sample and title.lower() in normalize_body(sample):
                    return True
        return False

    def snapshot(self, url: str = None, force: bool = False) -> Optional[Snapshot]:
        """获取响应指纹（带跨模块缓存）。

        相比直接 self.get()，同一 URL 在一次扫描中只拉一次；
        后续判断用 status/length/digest/标题，不再重复下载正文。
        """
        url = url or self.target
        with self.ctx._snap_lock:
            if not force and url in self.ctx._snap:
                return self.ctx._snap[url]
        snap = make_snapshot(url, self.get(url))
        with self.ctx._snap_lock:
            self.ctx._snap[url] = snap
        return snap

    def map(self, fn: Callable, items: Iterable, workers: int = None) -> List:
        """并发对 items 执行 fn，返回非 None 结果列表。"""
        items = list(items)
        if not items:
            return []
        workers = workers or self.threads
        results = []
        with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            futures = [ex.submit(fn, it) for it in items]
            for fut in as_completed(futures):
                try:
                    res = fut.result()
                except Exception:
                    res = None
                if res is not None:
                    results.append(res)
        return results

    def add(self, category, severity, detail, evidence="", url="", confidence="确认",
            tag=None):
        """上报一条发现；自动附上触发它的 HTTP 请求/响应报文（v14.2）。"""
        http = {}
        try:
            http = evidence_mod.attach(self, url)
        except Exception:                       # noqa: BLE001
            http = {}
        return self.result.add(category, severity, detail, evidence, url,
                               confidence, tag,
                               http_request=http.get("http_request", ""),
                               http_response=http.get("http_response", ""))

    def injection_targets(self, common_params: list = None) -> list:
        """
        构造 (url, method, params, param_name) 测试目标列表：
          - 爬虫发现的每个注入点的每个参数
          - 若未发现真实参数，则在种子 URL 上退回测试 common_params
        """
        targets = []
        real_found = False
        for ip in self.ctx.injection_points:
            if ip["source"] in ("url", "form"):
                real_found = True
            for pname in ip["params"]:
                targets.append((ip["url"], ip["method"], dict(ip["params"]), pname))

        if not real_found and common_params:
            seed = self.target
            for pname in common_params:
                targets.append((seed, "GET", {pname: "1"}, pname))
        return targets

    def run(self):
        raise NotImplementedError
