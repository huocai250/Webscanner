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

from core.config import ScanConfig, USER_AGENTS
from core.result import ScanResult
from core import evidence as evidence_mod
from core.oob import build_oob

# 线程数硬上限：GUI 限制 1-64，命令行/配置文件/分布式任务可能传入任意值
MAX_THREADS = 256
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


def build_session(cfg: ScanConfig) -> requests.Session:
    session = requests.Session()
    session.verify = cfg.verify_ssl
    session.headers.update({"User-Agent": cfg.user_agent})
    if cfg.cookies:
        session.cookies.update(cfg.cookies)
    if cfg.headers:
        session.headers.update(cfg.headers)
    if cfg.proxy:
        session.proxies = {"http": cfg.proxy, "https": cfg.proxy}
    # 连接池调优
    adapter = requests.adapters.HTTPAdapter(
        pool_connections=cfg.threads * 2,
        pool_maxsize=cfg.threads * 2,
        max_retries=0,               # 重试逻辑自己处理
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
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
        self.session = build_session(config)
        self.limiter = RateLimiter(config.rate)
        self._baseline: dict = {}
        self._baseline_lock = threading.Lock()
        self._scope_warned = set()

        # 爬虫填充、其它模块消费的注入点列表
        # 每项：{"url","method","params"(dict),"source"}
        self.injection_points: List[dict] = []
        self._ip_lock = threading.Lock()
        self._ip_seen = set()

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
            sess = build_session(self.config)
            _copy_session_state(self.session, sess)
            local.session = sess
        return sess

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
    def request(self, method: str, url: str, **kwargs) -> Optional[requests.Response]:
        """带作用域校验、限速、礼貌延迟与重试的统一请求入口。"""
        if not self.config.in_scope(url):
            host = url.split("/")[2] if "://" in url else url
            if host not in self.ctx._scope_warned:
                self.ctx._scope_warned.add(host)
                log("SKIP", f"跳过作用域外目标: {host}")
            return None

        # 请求预算：超过 max_requests 后停止发起新请求（0 表示不限制）
        budget = getattr(self.config, "max_requests", 0)
        if budget and self.result.request_count >= budget:
            if not getattr(self.ctx, "_budget_warned", False):
                self.ctx._budget_warned = True
                log("WARN", f"已达请求预算上限 {budget}，后续请求将被跳过")
            return None

        kwargs.setdefault("timeout", self.timeout)
        if self.config.random_agent:
            hdrs = dict(kwargs.get("headers") or {})
            hdrs.setdefault("User-Agent", random.choice(USER_AGENTS))
            kwargs["headers"] = hdrs

        attempts = self.config.retries + 1
        for i in range(attempts):
            self.ctx.limiter.wait()
            try:
                resp = self.thread_session().request(method, url, **kwargs)
                self.result.incr_requests()
                if resp.status_code >= 400 and not resp.content:
                    # 部分服务端在 4xx/5xx 后立刻断链，连接池复用会读到空 body，
                    # 导致报错型检测全部漏报；用独立连接（Connection: close）重取一次。
                    retry_kwargs = dict(kwargs)
                    hdrs = dict(retry_kwargs.get("headers") or {})
                    hdrs["Connection"] = "close"
                    retry_kwargs["headers"] = hdrs
                    try:
                        resp2 = self.thread_session().request(method, url, **retry_kwargs)
                        self.result.incr_requests()
                        if resp2.content:
                            resp = resp2
                    except (requests.ConnectionError, requests.Timeout):
                        pass
                # v14.2：记录原始请求/响应，供发现条目附带可复现报文
                try:
                    self.ctx.evidence.record(
                        method, url,
                        evidence_mod.dump_request(getattr(resp, "request", None)),
                        evidence_mod.dump_response(resp),
                    )
                except Exception:               # noqa: BLE001 - 取证失败不影响扫描
                    pass
                polite_delay(self.config.delay, self.config.jitter)
                return resp
            except (requests.ConnectionError, requests.Timeout):
                if i < attempts - 1:
                    # 指数退避
                    import time
                    time.sleep(0.3 * (2 ** i))
                    continue
                return None
            except Exception:
                return None
        return None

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

    def probe_get(self, url: str) -> Optional[requests.Response]:
        """幂等 GET 探测（跨模块共享缓存）。用于批量路径存在性检测，
        避免 exposure/dirbust/apidocs/templates 重复请求同一路径。"""
        with self.ctx._probe_lock:
            if url in self.ctx.probe_cache:
                return self.ctx.probe_cache[url]
        resp = self.get(url)
        with self.ctx._probe_lock:
            self.ctx.probe_cache[url] = resp
        return resp

    def calibrate_soft404(self):
        """校准软 404：请求两个几乎必然不存在的随机路径，记录其状态与内容样本。
        跨模块共享，只做一次。基于内容相似度识别软 404（比精确长度更稳健）。"""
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
        if not resp or not s:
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
