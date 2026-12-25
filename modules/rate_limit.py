"""
速率限制缺失检测（主动、只读、严格限量）

做法：挑一个已发现的登录/API 类端点（没有就用目标首页），
先看基线响应有没有 RateLimit/X-RateLimit/Retry-After 头；
再以小批量（默认 12 次）顺序 GET 同一 URL，观察是否出现
429 或限流头。全程不提交任何凭据、不做登录尝试——测的是
「有没有限流机制」，不是爆破。12 次全通且无限流迹象只报
LOW/疑似（限流阈值可能高于探测次数，结论需人工复核）。

passive 模式：模块 passive=False，引擎直接跳过；run() 内再守一道。
no-exploit：本模块没有利用动作，照常检测。
Author: 火柴 | GitHub: huocai250
"""
from urllib.parse import urlparse

from core.categories import Category
from core.colors import log
from core.scanner import BaseScanner

LIMIT_HEADERS = ("ratelimit-limit", "ratelimit-remaining", "x-ratelimit-limit",
                 "x-ratelimit-remaining", "x-rate-limit-limit", "retry-after")
_HINTS = ("login", "signin", "sign-in", "auth", "token", "password",
          "reset", "otp", "verify", "/api/")


def has_limit_headers(headers) -> bool:
    keys = {str(k).lower() for k in (headers or {})}
    return bool(keys & set(LIMIT_HEADERS))


def pick_endpoint(discovered, target: str) -> str:
    """优先挑登录/API 类已发现 URL（同源、GET 可达的页面），否则目标首页。"""
    best, best_score = target, -1
    thost = urlparse(target).netloc
    for url in discovered or []:
        p = urlparse(url)
        if p.netloc != thost:
            continue
        score = sum(2 if h in p.path.lower() else 0 for h in _HINTS)
        if score > best_score:
            best, best_score = url.split("#")[0], score
    return best


class RateLimitScanner(BaseScanner):
    name = "ratelimit"
    passive = False

    BURST = 12          # 探测请求数上限（小批量、顺序发送）

    @classmethod
    def payloads(cls) -> int:
        return cls.BURST

    def run(self):
        if getattr(self.config, "passive", False):
            return
        log("INFO", "速率限制缺失检测（只读小批量探测）...")
        endpoint = pick_endpoint(
            getattr(self.ctx, "discovered_urls", []), self.target)
        base = self.baseline(self.target)
        if base is not None and has_limit_headers(base.headers):
            log("INFO", "  基线响应已带限流头，跳过突发探测")
            return
        statuses, limited = [], False
        for _ in range(self.BURST):
            r = self.get(endpoint, allow_redirects=False)
            if r is None:
                break
            statuses.append(r.status_code)
            if r.status_code == 429 or has_limit_headers(r.headers):
                limited = True
                break
        if limited or len(statuses) < self.BURST:
            if limited:
                log("INFO", f"  {endpoint} 存在限流（{statuses}）")
            return
        if all(s < 500 for s in statuses):
            self.add(Category.MISC, "LOW",
                     f"疑似缺少速率限制：对 {urlparse(endpoint).path or '/'} "
                     f"连续 {self.BURST} 次只读请求均未触发 429 且无 "
                     "RateLimit 头（登录/验证码/敏感 API 应限流防爆破与滥用；"
                     "阈值可能高于探测次数，请人工复核）",
                     evidence=f"状态码序列 {statuses}", url=endpoint,
                     confidence="疑似", tag="ratelimit:absent")
            log("VULN", "[限流] 未观察到速率限制迹象")
