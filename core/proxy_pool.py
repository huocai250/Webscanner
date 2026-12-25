"""
代理池（功能 11）：多代理轮换 + 健康检查 + 失败冷却。

此前扫描器只支持单个 ``--proxy``：代理一挂，整轮扫描的请求全部
失败，且所有请求都从同一个出口 IP 发出，容易被目标限速/封禁。

本模块提供：

- ``ProxyPool``：线程安全的代理池，支持 round_robin / random /
  least_used 三种轮换策略；连续失败达阈值的代理进入冷却期，
  冷却期内不再被选中，冷却结束后自动恢复试用；
- 健康检查：``health_check()`` 可注入 checker（测试用 mock），
  默认 checker 经代理请求一个探活 URL（仅显式调用时才发请求，
  构造池子本身不产生任何网络流量）；
- 与扫描请求层的接入在 ``core/scanner.py``：配置了代理池时，
  每个请求（及每次重试、每个重定向跳）从池中取一个代理注入
  ``proxies=``；池中无可用代理时**失败关闭**（不发请求），
  绝不静默退回直连——用户配代理往往正是为了不暴露真实出口。

配置入口（供 main 接入，见 ``add_proxy_arguments``）::

    --proxy-pool http://127.0.0.1:8080,http://127.0.0.1:8081
    --proxy-file proxies.txt        # 每行一个，# 为注释
    --proxy-strategy round_robin|random|least_used
    --proxy-health-check [--proxy-health-url URL]

也可编程使用::

    cfg = ScanConfig(target=..., proxy_pool=["http://127.0.0.1:8080", ...])
    pool = ProxyPool(["127.0.0.1:8080"], max_failures=3, cooldown=60)
    entry = pool.acquire()          # -> ProxyEntry | None
    pool.mark_success(entry) / pool.mark_failure(entry, error)

Author: 火柴 | GitHub: huocai250
"""
from __future__ import annotations

import os
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional
from urllib.parse import urlparse

# requests 能直接用的代理 scheme（socks 需 PySocks，缺失时请求层会报错，
# 这里只做格式校验，不预判运行环境）
SUPPORTED_SCHEMES = frozenset({"http", "https", "socks5", "socks5h", "socks4", "socks4a"})
STRATEGIES = ("round_robin", "random", "least_used")
DEFAULT_HEALTH_URL = "http://example.com/"


def normalize_proxy(raw) -> Optional[str]:
    """把一条代理写法归一化成 ``scheme://[user:pass@]host:port``。

    接受 ``127.0.0.1:8080``（补 http://）、``http://user:pass@h:8080``、
    ``socks5://h:1080``；空串/注释/格式非法返回 None（调用方决定
    是跳过还是报错）。口令原样保留，不做编解码猜测。
    """
    text = str(raw or "").strip()
    if not text or text.startswith("#"):
        return None
    if "://" not in text:
        text = "http://" + text
    try:
        parsed = urlparse(text)
        port = parsed.port
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    if scheme not in SUPPORTED_SCHEMES or not parsed.hostname:
        return None
    if port is not None and not (0 < port < 65536):
        return None
    host = parsed.hostname
    if ":" in host and not host.startswith("["):     # IPv6 字面量
        host = f"[{host}]"
    auth = ""
    if parsed.username:
        auth = parsed.username
        if parsed.password:
            auth += ":" + parsed.password
        auth += "@"
    netloc = f"{auth}{host}" + (f":{port}" if port else "")
    return f"{scheme}://{netloc}"


def redact_proxy(url: str) -> str:
    """日志用：抹掉代理口令，保留 scheme/用户/host。"""
    parsed = urlparse(str(url or ""))
    if not parsed.password:
        return str(url or "")
    auth = (parsed.username or "") + ":***@"
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{auth}{host}{port}"


def parse_proxy_list(source) -> list:
    """从多种来源解析代理列表（去重保序，非法条目跳过）。

    source 可以是：list/tuple/set、逗号/分号/空白/换行分隔的字符串、
    已存在的代理文件路径（每行一条，# 注释）、单个 ProxyEntry/ProxyPool。
    """
    items: list = []
    if source is None:
        return items
    if isinstance(source, ProxyPool):
        return [e.url for e in source.entries]
    if isinstance(source, ProxyEntry):
        return [source.url]
    if isinstance(source, (list, tuple, set)):
        for item in source:
            items.extend(parse_proxy_list(item))
    elif isinstance(source, str):
        text = source.strip()
        if text and os.path.isfile(text):
            items.extend(load_proxy_file(text))
        else:
            for chunk in text.replace(";", ",").replace("\n", ",").split(","):
                for piece in chunk.split():
                    items.append(piece)
    else:
        items.append(str(source))
    out, seen = [], set()
    for item in items:
        normalized = normalize_proxy(item)
        if normalized and normalized not in seen:
            seen.add(normalized)
            out.append(normalized)
    return out


def load_proxy_file(path: str) -> list:
    """读代理文件：每行一条，空行与 # 注释忽略，行内 # 后为注释。"""
    proxies = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.split("#", 1)[0].strip()
            if line:
                proxies.append(line)
    return parse_proxy_list(proxies)


@dataclass
class ProxyEntry:
    """池中一个代理及其健康状态。"""

    url: str
    successes: int = 0
    failures: int = 0
    consecutive_failures: int = 0
    uses: int = 0
    healthy: Optional[bool] = None      # None=未检查/未知，仍可试用
    latency_ms: Optional[float] = None
    last_used: float = 0.0
    last_checked: float = 0.0
    cooldown_until: float = 0.0
    last_error: str = ""

    def as_requests_dict(self) -> dict:
        return {"http": self.url, "https": self.url}

    def available(self, now: float) -> bool:
        return self.cooldown_until <= now

    def to_dict(self) -> dict:
        return {
            "proxy": redact_proxy(self.url),
            "healthy": self.healthy,
            "uses": self.uses,
            "successes": self.successes,
            "failures": self.failures,
            "consecutive_failures": self.consecutive_failures,
            "latency_ms": self.latency_ms,
            "cooldown_until": self.cooldown_until or None,
            "last_error": self.last_error,
        }


class ProxyPool:
    """线程安全代理池：轮换取用、失败计数、冷却与健康检查。

    参数：
      proxies        任意 parse_proxy_list 能吃的形式；
      strategy       round_robin（默认）/ random / least_used；
      max_failures   连续失败达到该次数后进入冷却（<=0 表示永不冷却）；
      cooldown       冷却秒数，结束后自动恢复试用；
      health_url     健康检查探活 URL（checker 未注入时用）；
      checker        可注入的探活函数 checker(entry, url, timeout)
                     -> bool 或 (bool, latency_ms)，抛异常视为不健康；
      clock / rng    可注入，便于测试（mock 时间与随机）。
    """

    def __init__(self, proxies=None, *, strategy: str = "round_robin",
                 max_failures: int = 3, cooldown: float = 60.0,
                 health_url: str = None, checker: Callable = None,
                 clock: Callable = None, rng: random.Random = None):
        self.entries = [ProxyEntry(url=u) for u in parse_proxy_list(proxies)]
        self._by_url = {e.url: e for e in self.entries}
        self.strategy = strategy if strategy in STRATEGIES else "round_robin"
        self.max_failures = int(max_failures)
        self.cooldown = float(cooldown)
        self.health_url = health_url or DEFAULT_HEALTH_URL
        self._checker = checker
        self._clock = clock or time.time
        self._rng = rng or random.Random()
        self._index = 0
        self._lock = threading.Lock()

    # ---- 基本属性 --------------------------------------------------
    def __len__(self) -> int:
        return len(self.entries)

    def __bool__(self) -> bool:
        return bool(self.entries)

    def __iter__(self):
        return iter(list(self.entries))

    @classmethod
    def from_config(cls, cfg) -> Optional["ProxyPool"]:
        """从 ScanConfig（或任意带同名字段的对象）构造池子；未配置返回 None。

        读取字段（全部可选，getattr 兜底，老配置对象也能用）：
        proxy_pool / proxies（列表或分隔串）、proxy_file（文件路径）、
        proxy（单代理，作为池中一员）、proxy_strategy、
        proxy_max_failures、proxy_cooldown、proxy_health_url。
        """
        sources = []
        for attr in ("proxy_pool", "proxies"):
            value = getattr(cfg, attr, None)
            if value:
                sources.append(value)
        proxy_file = getattr(cfg, "proxy_file", None)
        if proxy_file:
            sources.append(load_proxy_file(proxy_file))
        single = getattr(cfg, "proxy", None)
        if single:
            sources.append(single)
        urls: list = []
        for source in sources:
            for url in parse_proxy_list(source):
                if url not in urls:
                    urls.append(url)
        if not urls:
            return None
        # 只有一个单代理且没显式配池子时不建池：保持旧行为
        # （session.proxies 直连该代理），避免无谓改变请求层语义。
        explicit = bool(getattr(cfg, "proxy_pool", None)
                        or getattr(cfg, "proxies", None) or proxy_file)
        if not explicit:
            return None
        return cls(
            urls,
            strategy=getattr(cfg, "proxy_strategy", "round_robin") or "round_robin",
            max_failures=getattr(cfg, "proxy_max_failures", 3),
            cooldown=getattr(cfg, "proxy_cooldown", 60.0),
            health_url=getattr(cfg, "proxy_health_url", None),
        )

    # ---- 取用与回报考 ----------------------------------------------
    def _resolve(self, proxy) -> Optional[ProxyEntry]:
        if isinstance(proxy, ProxyEntry):
            return self._by_url.get(proxy.url, proxy)
        return self._by_url.get(normalize_proxy(proxy) or "")

    def acquire(self, *, allow_cooling: bool = False) -> Optional[ProxyEntry]:
        """按策略取一个可用代理；无可用返回 None（调用方应失败关闭）。

        allow_cooling=True 时冷却中的代理也可取（取冷却结束最早的），
        仅供「宁可慢也要发」的显式场景，扫描请求层不用。
        """
        now = self._clock()
        with self._lock:
            if not self.entries:
                return None
            candidates = [e for e in self.entries if e.available(now)]
            if not candidates:
                if not allow_cooling:
                    return None
                entry = min(self.entries, key=lambda e: e.cooldown_until)
                entry.uses += 1
                entry.last_used = now
                return entry
            if self.strategy == "random":
                entry = self._rng.choice(candidates)
            elif self.strategy == "least_used":
                entry = min(candidates,
                            key=lambda e: (e.uses, e.consecutive_failures))
            else:  # round_robin：在全表上轮转，跳过冷却中的
                entry = candidates[0]
                for _ in range(len(self.entries)):
                    cand = self.entries[self._index % len(self.entries)]
                    self._index += 1
                    if cand.available(now):
                        entry = cand
                        break
            entry.uses += 1
            entry.last_used = now
            return entry

    def proxies_for_request(self) -> Optional[dict]:
        """取一个代理并返回 requests 的 proxies dict；无可用返回 None。"""
        entry = self.acquire()
        return entry.as_requests_dict() if entry else None

    def mark_success(self, proxy, latency_ms: float = None) -> None:
        entry = self._resolve(proxy)
        if entry is None:
            return
        with self._lock:
            entry.successes += 1
            entry.consecutive_failures = 0
            entry.healthy = True
            entry.cooldown_until = 0.0
            entry.last_error = ""
            if latency_ms is not None:
                entry.latency_ms = float(latency_ms)

    def mark_failure(self, proxy, error=None) -> None:
        """记录一次失败；连续失败达阈值则进入冷却并标不健康。"""
        entry = self._resolve(proxy)
        if entry is None:
            return
        with self._lock:
            entry.failures += 1
            entry.consecutive_failures += 1
            entry.last_error = str(error or "")[:200]
            if self.max_failures > 0 \
                    and entry.consecutive_failures >= self.max_failures:
                entry.healthy = False
                entry.cooldown_until = self._clock() + self.cooldown

    def revive(self, proxy=None) -> None:
        """手动恢复：清冷却与连续失败（proxy 为空恢复全部）。"""
        with self._lock:
            targets = self.entries if proxy is None else [self._resolve(proxy)]
            for entry in targets:
                if entry is not None:
                    entry.cooldown_until = 0.0
                    entry.consecutive_failures = 0
                    entry.healthy = None

    # ---- 健康检查 ----------------------------------------------------
    def _default_checker(self, entry: ProxyEntry, url: str, timeout: float):
        """默认探活：经代理 GET 探活 URL，拿到任意 HTTP 响应即算通。

        只在显式 health_check() 时调用；本地/mock 测试请注入 checker。
        """
        import requests
        started = time.monotonic()
        resp = requests.get(url, proxies=entry.as_requests_dict(),
                            timeout=timeout, allow_redirects=False)
        return resp is not None, (time.monotonic() - started) * 1000.0

    def check_one(self, proxy, *, url: str = None, timeout: float = 5.0,
                  checker: Callable = None) -> bool:
        entry = self._resolve(proxy)
        if entry is None:
            return False
        fn = checker or self._checker or self._default_checker
        try:
            outcome = fn(entry, url or self.health_url, timeout)
        except Exception as exc:                       # noqa: BLE001
            outcome = (False, None)
            error = exc
        else:
            error = None
        if isinstance(outcome, tuple):
            ok, latency = outcome[0], (outcome[1] if len(outcome) > 1 else None)
        else:
            ok, latency = bool(outcome), None
        with self._lock:
            entry.last_checked = self._clock()
        if ok:
            self.mark_success(entry, latency_ms=latency)
        else:
            # 健康检查失败直接冷却，不必等累计到阈值
            with self._lock:
                entry.failures += 1
                entry.consecutive_failures = max(
                    entry.consecutive_failures + 1, self.max_failures)
                entry.healthy = False
                entry.cooldown_until = self._clock() + self.cooldown
                entry.last_error = str(error or "health check failed")[:200]
        return bool(ok)

    def health_check(self, *, url: str = None, timeout: float = 5.0,
                     checker: Callable = None, workers: int = 1) -> dict:
        """检查全部代理，返回 {total, healthy, unhealthy, proxies:[...]}。"""
        if workers and workers > 1 and len(self.entries) > 1:
            with ThreadPoolExecutor(max_workers=min(workers, len(self.entries))) as ex:
                list(ex.map(lambda e: self.check_one(
                    e, url=url, timeout=timeout, checker=checker), self.entries))
        else:
            for entry in list(self.entries):
                self.check_one(entry, url=url, timeout=timeout, checker=checker)
        return self.stats()

    def stats(self) -> dict:
        now = self._clock()
        with self._lock:
            items = [e.to_dict() for e in self.entries]
            available = sum(1 for e in self.entries if e.available(now))
        return {
            "total": len(items),
            "available": available,
            "healthy": sum(1 for i in items if i["healthy"] is True),
            "unhealthy": sum(1 for i in items if i["healthy"] is False),
            "strategy": self.strategy,
            "proxies": items,
        }


# ---- CLI 接入（供 main 调用，本模块不改 main） --------------------------

def add_proxy_arguments(parser) -> None:
    """给 argparse parser 注册代理池参数（--proxy-pool 等）。"""
    group = parser.add_argument_group("代理池")
    group.add_argument("--proxy-pool", metavar="URLS",
                       help="多代理轮换，逗号分隔，如 "
                            "http://127.0.0.1:8080,http://127.0.0.1:8081")
    group.add_argument("--proxy-file", metavar="PATH",
                       help="代理文件，每行一个代理（# 为注释）")
    group.add_argument("--proxy-strategy", choices=STRATEGIES,
                       default="round_robin", help="轮换策略（默认 round_robin）")
    group.add_argument("--proxy-max-failures", type=int, default=3,
                       help="连续失败多少次后冷却该代理（默认 3，0=永不冷却）")
    group.add_argument("--proxy-cooldown", type=float, default=60.0,
                       help="代理冷却秒数（默认 60）")
    group.add_argument("--proxy-health-check", action="store_true",
                       help="扫描前对池中代理做一次健康检查")
    group.add_argument("--proxy-health-url", metavar="URL",
                       help=f"健康检查探活 URL（默认 {DEFAULT_HEALTH_URL}）")


def apply_proxy_args(cfg, args) -> Optional[ProxyPool]:
    """把 CLI 参数写入 cfg 并返回构造好的池子（未配置代理池返回 None）。

    main 接入方式：解析参数后 ``apply_proxy_args(cfg, args)``；
    ScanContext 会按 cfg 字段自动建池，这里返回池子供启动日志展示。
    """
    if getattr(args, "proxy_pool", None):
        cfg.proxy_pool = parse_proxy_list(args.proxy_pool)
    if getattr(args, "proxy_file", None):
        cfg.proxy_file = args.proxy_file
    for attr in ("proxy_strategy", "proxy_max_failures", "proxy_cooldown",
                 "proxy_health_url"):
        value = getattr(args, attr, None)
        if value is not None:
            setattr(cfg, attr, value)
    if getattr(args, "proxy_health_check", False):
        cfg.proxy_health_check = True
    return ProxyPool.from_config(cfg)


__all__ = [
    "ProxyEntry", "ProxyPool", "normalize_proxy", "redact_proxy",
    "parse_proxy_list", "load_proxy_file",
    "add_proxy_arguments", "apply_proxy_args",
    "SUPPORTED_SCHEMES", "STRATEGIES", "DEFAULT_HEALTH_URL",
]
