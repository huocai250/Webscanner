"""
越权访问检测模块（A/B 双账号对比，v14）
Author: 火柴 | GitHub: huocai250

需要同时给出两个账号的凭据（--auth-a / --auth-b），两种写法都支持：
    --auth-a "sessionid=aaa; role=user"      -> 当 Cookie 用
    --auth-b "Authorization: Bearer bbb"     -> 当请求头用
两者解析成 (headers, cookies) 后各自使用一个独立 Session（不共用 cookiejar，
避免 A 的 Set-Cookie 串到 B 身上），每次请求再显式带上本人的 headers/cookies。

判定：
  * A 能访问（200 且正文够长），B 也 200 且正文相似度 > 0.95
      -> MEDIUM「疑似水平越权」（同一资源两个账号都能看到）
  * A 200 / B 401|403 -> 正常，不报
  * A 401|403 / B 200 -> HIGH「权限倒置」
  * B 的响应里出现 A 响应中的敏感值（订单号/邮箱/手机号/身份证/余额）-> HIGH

相似度用 difflib.SequenceMatcher.quick_ratio()；两个 Session 都走
BaseScanner.request，受作用域、限速与请求预算约束。
"""
import difflib
import re
import threading
from core.categories import Category
from core.colors import log
from core.scanner import BaseScanner, build_session

# 受保护路径特征：命中越多的目标优先测试（registry.PAYLOAD_TABLE 会统计本常量）
PROTECTED_HINTS = [
    "/admin",
    "/user",
    "/account",
    "/order",
    "/api/v1/me",
    "/profile",
    "/member",
    "/dashboard",
    "/setting",
    "/billing",
]

# 敏感数据正则（第 1 组为取值，没有分组时取整体匹配）
SENSITIVE_PATTERNS = [
    ("邮箱", re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")),
    ("手机号", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    ("身份证", re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")),
    ("订单号", re.compile(
        r"(?i)(?:order[_\-]?(?:id|no|number)|订单号)\"?\s*[:=]\s*\"?([A-Za-z0-9\-]{4,})")),
    ("余额", re.compile(r"(?i)(?:balance|余额)\"?\s*[:=]\s*\"?(-?\d+(?:\.\d+)?)")),
]

# 通用的公共邮箱不算「A 的敏感内容」
_GENERIC_EMAIL = re.compile(
    r"(?i)^(?:noreply|no-reply|support|admin|info|contact|help|sales|service|"
    r"example|test)@")


def _parse_cred(text):
    """解析凭据文本，返回 (headers, cookies)。

    - "Authorization: Bearer xxx" / "Cookie: a=1; b=2" / 任意 "X-Token: v" -> headers
    - "sessionid=abc; role=user"                                        -> cookies
    """
    headers, cookies = {}, {}
    if not text:
        return headers, cookies
    text = str(text).strip()
    if not text:
        return headers, cookies
    if "\n" in text:                      # 多行：逐行解析后合并
        for line in text.splitlines():
            h, c = _parse_cred(line)
            headers.update(h)
            cookies.update(c)
        return headers, cookies
    m = re.match(r"^([A-Za-z0-9_\-]+)\s*:\s*(.+)$", text, re.S)
    if m:
        name, value = m.group(1), m.group(2).strip()
        if name.lower() == "cookie":       # "Cookie: a=1; b=2" 拆进 cookies
            return _parse_cred(value)
        headers[name] = value
        return headers, cookies
    for part in text.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if name:
            cookies[name] = value.strip()
    return headers, cookies


def _similar(a, b):
    """两段正文的相似度（quick_ratio 足够快，用于大批量对比）。"""
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a[:4000], b[:4000]).quick_ratio()


def _sensitive_values(text):
    """抽取正文里的敏感取值，返回 {"类型:取值", ...}。"""
    out = set()
    if not text:
        return out
    blob = text[:200000]
    for kind, rx in SENSITIVE_PATTERNS:
        for m in rx.finditer(blob):
            value = m.group(1) if m.groups() else m.group(0)
            if not value:
                continue
            if kind == "邮箱" and _GENERIC_EMAIL.match(value):
                continue
            out.add(f"{kind}:{value[:40]}")
            if len(out) >= 50:
                return out
    return out


def _mask(value):
    """证据里对敏感值做部分脱敏。"""
    return value if len(value) <= 6 else value[:3] + "***" + value[-2:]


def _drop_auth_headers(sess):
    for name in list(sess.headers.keys()):
        if name.lower() in ("authorization", "cookie", "proxy-authorization"):
            sess.headers.pop(name, None)


def _request_with_session(scanner, sess, method, url, **kwargs):
    """临时把当前线程会话换成 sess，再走 scanner.request（保留限速/预算/作用域）。"""
    ctx = scanner.ctx
    local = getattr(ctx, "_tls", None)
    if local is None:
        local = threading.local()
        ctx._tls = local
    prev = getattr(local, "session", None)
    local.session = sess
    try:
        return scanner.request(method, url, **kwargs)
    finally:
        if prev is not None:
            local.session = prev
        else:
            try:
                del local.session
            except AttributeError:
                pass


class AuthzScanner(BaseScanner):
    name = "authz"
    passive = False

    MAX_TARGETS = 40           # 最多对比 40 个 URL
    SIMILARITY = 0.95          # 双账号正文相似度阈值
    MIN_BODY = 80              # 正文过短（错误页/空响应）不参与水平越权判定

    def __init__(self, ctx):
        super().__init__(ctx)
        self._tls = threading.local()
        self._hdr_a, self._ck_a = {}, {}
        self._hdr_b, self._ck_b = {}, {}

    # ---- 主流程 ------------------------------------------------------
    def run(self):
        log("INFO", "越权访问检测（A/B 双账号对比）...")
        a_text = getattr(self.config, "auth_a", None)
        b_text = getattr(self.config, "auth_b", None)
        if not a_text or not b_text:
            log("INFO", "未提供双账号凭据，跳过越权扫描")
            return

        self._hdr_a, self._ck_a = _parse_cred(a_text)
        self._hdr_b, self._ck_b = _parse_cred(b_text)
        if not (self._hdr_a or self._ck_a) or not (self._hdr_b or self._ck_b):
            log("INFO", "未提供双账号凭据，跳过越权扫描")
            return

        targets = self._targets()
        if not targets:
            log("INFO", "  无可对比的目标 URL")
            return
        log("INFO", f"  双身份对比 {len(targets)} 个目标")
        self.map(self._check, targets)

    # ---- 目标集合 ----------------------------------------------------
    def _targets(self):
        """self.target + 已发现注入点的 URL，受保护路径优先，最多 40 个。"""
        urls, seen = [], set()

        def push(u):
            if not u or not isinstance(u, str):
                return
            u = u.split("#")[0]
            if u in seen:
                return
            seen.add(u)
            urls.append(u)

        push(self.target)
        for ip in self.ctx.injection_points:
            push(ip.get("url"))

        def rank(u):
            low = u.lower()
            for i, hint in enumerate(PROTECTED_HINTS):
                if hint in low:
                    return i
            return len(PROTECTED_HINTS)

        urls.sort(key=rank)            # 稳定排序：同优先级保持发现顺序
        cap = int(getattr(self.config, "max_endpoints", self.MAX_TARGETS)
                  or self.MAX_TARGETS)
        return urls[:cap] if cap > 0 else urls

    # ---- 双身份对比 --------------------------------------------------
    def _check(self, url):
        ra = self._fetch("a", self._hdr_a, self._ck_a, url)
        rb = self._fetch("b", self._hdr_b, self._ck_b, url)
        if ra is None or rb is None:
            return None

        sa, sb = ra.status_code, rb.status_code
        body_a = (ra.text or "")[:8000]
        body_b = (rb.text or "")[:8000]
        tag = f"authz:{url}"

        # 权限倒置：低权限能看，高权限反而被拒
        if sa in (401, 403) and sb == 200 and body_b.strip():
            log("VULN", f"[权限倒置] {url}")
            self.add(Category.AUTHZ, "HIGH",
                     f"权限倒置：账号 A 访问 {url} 被拒（{sa}），账号 B 却返回 200",
                     evidence=f"A={sa} B={sb} len={len(body_b)} @ {url}",
                     url=url, tag=tag)
            return url

        # A 都访问不了（或只是错误页），不做后续判断
        if sa != 200 or not body_a.strip() or len(body_a) < self.MIN_BODY:
            return None

        sim = _similar(body_a, body_b)
        if sb == 200 and sim > self.SIMILARITY:
            log("VULN", f"[疑似水平越权] {url} sim={sim:.2f}")
            self.add(Category.AUTHZ, "MEDIUM",
                     f"疑似水平越权：同一 URL 用两个账号访问均返回 200 且正文相似度 "
                     f"{sim:.2f}（阈值 {self.SIMILARITY}），资源未按用户隔离",
                     evidence=(f"A=200(len={len(body_a)}) B=200(len={len(body_b)}) "
                               f"sim={sim:.3f} @ {url}"),
                     url=url, confidence="疑似", tag=tag)

        # B 直接拿到了 A 的敏感数据（订单号/邮箱/手机号/身份证/余额）
        if sb == 200:
            leaked = _sensitive_values(body_a) & _sensitive_values(body_b)
            if leaked:
                sample = "; ".join(sorted(_mask(x) for x in leaked)[:3])
                log("VULN", f"[越权读取] {url} 共享敏感值 {len(leaked)} 项")
                self.add(Category.AUTHZ, "HIGH",
                         f"越权读取：B 身份访问 {url} 返回了 A 身份可见的敏感数据"
                         f"（{len(leaked)} 项）",
                         evidence=f"共享敏感值: {sample}", url=url, tag=tag)
                return url
        return None

    # ---- 网络层 ------------------------------------------------------
    def _fetch(self, ident, headers, cookies, url):
        sess = self._session(ident, headers, cookies)
        return _request_with_session(self, sess, "GET", url,
                                     headers=headers or None,
                                     cookies=cookies or None)

    def _session(self, ident, headers, cookies):
        """每个身份在本线程内一个独立 Session（cookie 罐互不相通）。"""
        store = getattr(self._tls, "sessions", None)
        if store is None:
            store = {}
            self._tls.sessions = store
        sess = store.get(ident)
        if sess is not None:
            return sess

        sess = build_session(self.config)
        try:
            sess.cookies.clear()       # 丢掉全局 --cookie，改用本身份凭据
        except Exception:
            pass
        _drop_auth_headers(sess)
        for name, value in (headers or {}).items():
            sess.headers[name] = value
        for name, value in (cookies or {}).items():
            sess.cookies.set(name, value)
        store[ident] = sess
        return sess
