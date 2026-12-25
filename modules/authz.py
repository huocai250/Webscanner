"""
越权访问检测模块（A/B 双账号对比，v14）
Author: 火柴 | GitHub: huocai250

需要同时给出两个账号的凭据（--auth-a / --auth-b），两种写法都支持：
    --auth-a "sessionid=aaa; role=user"      -> 当 Cookie 用
    --auth-b "Authorization: Bearer bbb"     -> 当请求头用
两者解析成 (headers, cookies) 后各自使用一个独立 Session（不共用 cookiejar，
避免 A 的 Set-Cookie 串到 B 身上），每次请求再显式带上本人的 headers/cookies。

判定（A/B 双账号 + 匿名三方对照）：
  * 匿名也能 200 拿到同一份敏感数据（邮箱/余额等）
      -> HIGH「未授权/越权访问」（/api/users 类接口）
  * 匿名也能 200 看到同样正文且无敏感数据 -> 公开页面，不报
      （此前只比 A/B，首页/文章/搜索页全被报成「疑似水平越权」）
  * 匿名被拒（401/403 或正文不同），A/B 均 200 且相似度 > 0.95：
      共享敏感值 -> HIGH「越权读取」；
      受保护路径（/admin、/order 等）-> MEDIUM「疑似水平越权」；
      其余共享的登录后页面（通用首页等）不报
  * A 200 / B 401|403 -> 正常，不报
  * A 401|403 / B 200 且非公开页 -> HIGH「权限倒置」

目标集：种子 URL + 注入点（带原始参数）+ 爬虫已发现 URL
（含 JSON 接口）+ API 规范端点，受保护路径优先。

IDOR 邻位探测（B 组完善）：对带数字/UUID 资源标识的目标（路径段或
id 类查询参数），用 B 身份请求邻位标识（id+1 / UUID 末位翻转），
匿名同请求对照。B 能读到邻位对象（响应含敏感值或 JSON id 字段等于
邻位值）、匿名却读不到 -> HIGH「疑似 IDOR」。只发 GET 只读重放，
不改写任何资源；passive 模式整模块不运行；A/B 凭据相同直接跳过
（同账号对比必然「相同」，只会产噪音）。


相似度用 difflib.SequenceMatcher.quick_ratio()；两个 Session 都走
BaseScanner.request，受作用域、限速与请求预算约束。
"""
import difflib
import json
import re
import threading
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
from core.categories import Category
from core.colors import log
from core.scanner import BaseScanner, build_anon_session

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



# id 类参数名（邻位探测优先这些；纯数字值的其它参数也纳入）
ID_PARAM_NAMES = frozenset({
    "id", "uid", "user_id", "userid", "order_id", "orderid", "account_id",
    "member_id", "profile_id", "doc_id", "file_id", "pid", "oid",
})
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _mutate_id_value(value):
    """邻位标识：数字 +1（0->1），UUID 翻转末位十六进制，其余 None。"""
    text = str(value)
    if text.isdigit():
        return str(int(text) + 1)
    if _UUID_RE.match(text):
        last = text[-1].lower()
        flipped = "0" if last != "0" else "1"
        return text[:-1] + flipped
    return None


def extract_id_slots(url):
    """找出 URL 里的资源标识槽位，返回 [(kind, key, value, mutated), ...]。

    kind='query' 时 key 为参数名；kind='path' 时 key 为路径段下标。
    只认数字/UUID 形态，避免把 slug/搜索词当资源 id 乱变。
    """
    slots = []
    parsed = urlparse(url or "")
    for i, segment in enumerate(parsed.path.split("/")):
        mutated = _mutate_id_value(segment)
        if mutated is not None:
            slots.append(("path", i, segment, mutated))
    for name, value in parse_qsl(parsed.query, keep_blank_values=True):
        mutated = _mutate_id_value(value)
        if mutated is not None and (name.lower() in ID_PARAM_NAMES
                                    or value.isdigit()):
            slots.append(("query", name, value, mutated))
    return slots


def mutate_url_id(url, slot):
    """按槽位把 URL 里的标识换成邻位值，返回新 URL。"""
    kind, key, _value, mutated = slot
    parsed = urlparse(url)
    if kind == "path":
        segments = parsed.path.split("/")
        segments[key] = mutated
        return urlunparse(parsed._replace(path="/".join(segments)))
    pairs = [(k, mutated if k == key else v)
             for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
    return urlunparse(parsed._replace(query=urlencode(pairs)))


def json_key_paths(text, limit=60):
    """提取 JSON 正文的键路径集合（结构对比用，非 JSON 返回空集）。"""
    try:
        data = json.loads(text or "")
    except Exception:
        return set()
    out = set()

    def walk(node, prefix, depth):
        if depth > 4 or len(out) >= limit:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                path = f"{prefix}.{k}" if prefix else str(k)
                out.add(path)
                walk(v, path, depth + 1)
        elif isinstance(node, list) and node:
            walk(node[0], prefix + "[]", depth + 1)

    walk(data, "", 0)
    return out


def _json_id_matches(text, expected):
    """JSON 正文里是否存在 id 类字段等于邻位值（对象确被读出的强信号）。"""
    try:
        data = json.loads(text or "")
    except Exception:
        return False
    stack = [data]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                if k.lower() in ID_PARAM_NAMES and str(v) == str(expected):
                    return True
                stack.append(v)
        elif isinstance(node, list):
            stack.extend(node)
    return False


class AuthzScanner(BaseScanner):
    name = "authz"
    passive = False

    MAX_TARGETS = 40           # 最多对比 40 个 URL
    MAX_IDOR_TARGETS = 15      # 邻位 IDOR 探测最多 15 个目标
    SIMILARITY = 0.95          # 双账号正文相似度阈值
    MIN_BODY = 80              # 正文过短（错误页/空响应）不参与水平越权判定

    def __init__(self, ctx):
        super().__init__(ctx)
        self._tls = threading.local()
        self._hdr_a, self._ck_a = {}, {}
        self._hdr_b, self._ck_b = {}, {}
        self._bodies = {}          # url -> (body_b, body_anon)，IDOR 对照复用
        self._bodies_lock = threading.Lock()

    # ---- 主流程 ------------------------------------------------------
    def run(self):
        log("INFO", "越权访问检测（A/B 双账号对比）...")
        if getattr(self.config, "passive", False):
            log("INFO", "  被动模式跳过越权对比（需带凭据重放）")
            return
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
        if (self._hdr_a, self._ck_a) == (self._hdr_b, self._ck_b):
            log("INFO", "A/B 凭据相同，跳过越权扫描（同账号对比无意义）")
            return

        targets = self._targets()
        if not targets:
            log("INFO", "  无可对比的目标 URL")
            return
        log("INFO", f"  双身份对比 {len(targets)} 个目标")
        self.map(self._check, targets)
        idor_targets = [u for u in targets if extract_id_slots(u)]
        if idor_targets:
            log("INFO", f"  IDOR 邻位探测 {min(len(idor_targets), self.MAX_IDOR_TARGETS)} 个目标")
            self.map(self._check_idor, idor_targets[:self.MAX_IDOR_TARGETS])

    # ---- 目标集合 ----------------------------------------------------
    def _targets(self):
        """种子 + 注入点（带参）+ 已发现 URL，受保护路径优先。

        此前只取注入点的裸 URL：/api/users?id=1 这类 JSON 接口
        因爬虫按 Content-Type 跳过登记根本进不来，带 id 的资源
        URL 也被剥掉参数（IDOR 目标恰恰是那个 id）。现在爬虫
        登记全部已发现 URL（含非 HTML），apispec 登记规范端点，
        这里一并纳入；注入点恢复原始查询串。
        """
        urls, seen = [], set()

        def push(u):
            if not u or not isinstance(u, str):
                return
            u = u.split("#")[0]
            # 尾斜杠变体视为同一目标（种子与种子/ 此前各报一条）
            key = u[:-1] if u.endswith("/") and \
                len(urlparse(u).path) > 1 else u.rstrip("/")
            if key in seen:
                return
            seen.add(key)
            urls.append(u)

        push(self.target)
        for ip in self.ctx.injection_points:
            url = ip.get("url")
            params = ip.get("params") or {}
            if url and params and ip.get("method", "GET") == "GET" \
                    and "?" not in url:
                url = url + "?" + urlencode(params)
            push(url)
        for url in getattr(self.ctx, "discovered_urls", []):
            push(url)

        # 同一路径已有带参版本时丢掉裸 URL，避免同一接口
        # （/api/users 与 /api/users?id=1）重复报同一条未授权
        with_query = {u.split("?")[0].rstrip("/") for u in urls if "?" in u}
        urls = [u for u in urls
                if "?" in u or u.rstrip("/") not in with_query
                or urlparse(u).path in ("", "/")]

        def rank(u):
            low = u.lower()
            for i, hint in enumerate(PROTECTED_HINTS):
                if hint in low:
                    return i
            if "/api" in low:
                return len(PROTECTED_HINTS)
            return len(PROTECTED_HINTS) + 1

        urls.sort(key=rank)            # 稳定排序：同优先级保持发现顺序
        cap = int(getattr(self.config, "max_endpoints", self.MAX_TARGETS)
                  or self.MAX_TARGETS)
        return urls[:cap] if cap > 0 else urls

    # ---- 三方对比（A / B / 匿名）-------------------------------------
    def _check(self, url):
        ra = self._fetch("a", self._hdr_a, self._ck_a, url)
        rb = self._fetch("b", self._hdr_b, self._ck_b, url)
        if ra is None or rb is None:
            return None
        # 匿名对照：区分「公开页面」与「未隔离的受保护资源」。
        # 没有这一方，任何人都能看的首页/文章页也会因 A/B 正文
        # 相同被报成疑似水平越权（公开页噪音）。
        ranon = self.get(url, anonymous=True)

        sa, sb = ra.status_code, rb.status_code
        body_a = (ra.text or "")[:8000]
        body_b = (rb.text or "")[:8000]
        body_anon = (ranon.text or "")[:8000] if ranon is not None else ""
        anon_ok = ranon is not None and ranon.status_code == 200 \
            and len(body_anon) >= self.MIN_BODY
        # 匿名看到的与登录态基本同一份正文 => 公开资源
        public = anon_ok and _similar(body_anon, body_b) > self.SIMILARITY
        with self._bodies_lock:
            self._bodies[url] = (body_b, body_anon)
        tag = f"authz:{url}"

        # 未授权访问：匿名直接拿到敏感数据，比水平越权更严重，
        # 优先报这一条。强敏感值（余额/订单号/身份证）或多项
        # 敏感值才算——公开联系页脚的单个手机号/邮箱不报。
        if anon_ok:
            leaked = _sensitive_values(body_anon)
            strong = {v for v in leaked
                      if v.split(":", 1)[0] in ("余额", "订单号", "身份证")}
            hinted = any(h in url.lower() for h in PROTECTED_HINTS) \
                or "/api" in url.lower()
            if leaked and (strong or len(leaked) >= 3
                           or (hinted and len(leaked) >= 2)) \
                    and (public or hinted or sb != 200):
                sample = "; ".join(sorted(_mask(x) for x in leaked)[:3])
                log("VULN", f"[未授权访问] {url} 匿名敏感值 {len(leaked)} 项")
                self.add(Category.AUTHZ, "HIGH",
                         f"未授权/越权访问：匿名访问 {url} 即可获取敏感数据"
                         f"（{len(leaked)} 项），接口未做鉴权",
                         evidence=f"anon=200 敏感值: {sample} @ {url}",
                         url=url, tag=tag)
                return url

        # 权限倒置：低权限能看，高权限反而被拒（公开页不算）
        if sa in (401, 403) and sb == 200 and body_b.strip() \
                and not public:
            log("VULN", f"[权限倒置] {url}")
            self.add(Category.AUTHZ, "HIGH",
                     f"权限倒置：账号 A 访问 {url} 被拒（{sa}），账号 B 却返回 200",
                     evidence=f"A={sa} B={sb} len={len(body_b)} @ {url}",
                     url=url, tag=tag)
            return url

        # A 都访问不了（或只是错误页），不做后续判断
        if sa != 200 or not body_a.strip() or len(body_a) < self.MIN_BODY:
            return None
        if sb != 200:
            return None                 # B 被拒：隔离正常
        if public:
            return None                 # 公开页面：A/B 相同是正常的

        sim = _similar(body_a, body_b)
        if sim <= self.SIMILARITY:
            return None

        # B 直接拿到了 A 的敏感数据
        leaked = _sensitive_values(body_a) & _sensitive_values(body_b)
        if leaked:
            sample = "; ".join(sorted(_mask(x) for x in leaked)[:3])
            log("VULN", f"[越权读取] {url} 共享敏感值 {len(leaked)} 项")
            self.add(Category.AUTHZ, "HIGH",
                     f"越权读取：B 身份访问 {url} 返回了 A 身份可见的敏感数据"
                     f"（{len(leaked)} 项）",
                     evidence=(f"共享敏感值: {sample}；JSON 键结构重合 "
                          f"{len(json_key_paths(body_a) & json_key_paths(body_b))} 项"),
                url=url, tag=tag)
            return url

        # 无敏感数据时只对受保护路径报疑似：登录后人人可见的
        # 通用页面（首页/产品列表）A/B 相同不构成越权证据。
        if any(hint in url.lower() for hint in PROTECTED_HINTS):
            log("VULN", f"[疑似水平越权] {url} sim={sim:.2f}")
            self.add(Category.AUTHZ, "MEDIUM",
                     f"疑似水平越权：受保护资源 {url} 匿名不可见，但两个账号"
                     f"访问均返回 200 且正文相似度 {sim:.2f}"
                     f"（阈值 {self.SIMILARITY}），资源未按用户隔离",
                     evidence=(f"A=200(len={len(body_a)}) B=200(len={len(body_b)}) "
                               f"anon={ranon.status_code if ranon is not None else '无响应'} "
                               f"sim={sim:.3f} @ {url}"),
                     url=url, confidence="疑似", tag=tag)
            return url
        return None

    # ---- IDOR 邻位探测（B 身份读邻位对象，匿名对照）-------------------
    def _check_idor(self, url):
        slots = extract_id_slots(url)
        if not slots:
            return None
        # 优先 id 类查询参数，其次路径段；每目标只变一个槽位
        slots.sort(key=lambda sl: 0 if sl[0] == "query" else 1)
        slot = slots[0]
        mutated_url = mutate_url_id(url, slot)
        if mutated_url == url:
            return None
        rb = self._fetch("b", self._hdr_b, self._ck_b, mutated_url)
        if rb is None or rb.status_code != 200:
            return None                 # B 读不到邻位：隔离正常
        body_mut = (rb.text or "")[:8000]
        if len(body_mut) < self.MIN_BODY:
            return None
        ranon = self.get(mutated_url, anonymous=True)
        body_anon = (ranon.text or "")[:8000] if ranon is not None else ""
        anon_ok = ranon is not None and ranon.status_code == 200 \
            and len(body_anon) >= self.MIN_BODY
        if anon_ok and _similar(body_anon, body_mut) > self.SIMILARITY:
            return None                 # 匿名也能读：公开资源，非 IDOR
        with self._bodies_lock:
            body_b_orig, _ = self._bodies.get(url, ("", ""))
        sensitive = _sensitive_values(body_mut)
        id_hit = _json_id_matches(body_mut, slot[3])
        # 强信号：JSON id 字段正好是邻位值；或邻位响应含敏感值且与
        # B 自己原对象的正文明显不同（不是同一份通用页面）。
        differs = not body_b_orig or _similar(body_b_orig, body_mut) <= 0.98
        if not (id_hit or (sensitive and differs)):
            return None
        sample = "; ".join(sorted(_mask(x) for x in sensitive)[:3])
        log("VULN", f"[疑似 IDOR] {url} -> {mutated_url}")
        self.add(Category.AUTHZ, "HIGH",
                 f"疑似 IDOR（水平越权）：B 身份把资源标识 {slot[2]} 改为邻位值 "
                 f"{slot[3]} 后仍可读取对象（匿名不可读），"
                 "服务端未校验对象归属",
                 evidence=(f"B mutated=200 id字段命中={id_hit} "
                           f"敏感值={sample or '无'} anon="
                           f"{ranon.status_code if ranon is not None else '无响应'} "
                           f"@ {mutated_url}"),
                 url=mutated_url, confidence="疑似",
                 tag=f"authz-idor:{url}")
        return mutated_url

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

        # 以匿名会话为底（丢掉全局 Cookie/自定义凭据头），再叠本身份凭据
        sess = build_anon_session(self.config)
        for name, value in (headers or {}).items():
            sess.headers[name] = value
        for name, value in (cookies or {}).items():
            sess.cookies.set(name, value)
        store[ident] = sess
        return sess
