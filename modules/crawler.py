"""
轻量爬虫模块（发现 URL 与注入点）
Author: 火柴 | GitHub: huocai250
v4.0 新增：BFS 爬取同源页面，收集带参数的 URL 与表单，
          供 SQLi/XSS/LFI/重定向等模块测试真实攻击面。

组 C 扩面：
- max_urls 计全部已访问 URL（含 JSON/JS 等非 HTML 与抓取失败），
  不再只计 HTML 页面，避免非 HTML 链接把队列无限撑大；
- 队列 + visited 总量上限（config.crawl_queue_max，缺省 max_urls*5），
  超限的链接丢弃并计数，不无限入队；
- URL 规范化去重：参数排序、尾斜杠、默认端口、fragment、host 小写；
- sitemap.xml / robots.txt 种子：robots 只读 Sitemap: 行（不解析
  Disallow、不据此过滤），sitemap 解析 <loc>，仅同源入队；
- JS 路由提取：href/src 之外，从内联 script 与外部 .js 响应里提取
  /api/ 路径字符串，同源登记为已发现 URL 并入队。
"""
import html as _html
import re
from collections import deque
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from core.scanner import BaseScanner
from core.colors import log
from utils.http import extract_links, extract_forms, url_params, strip_query

_DEFAULT_PORTS = {"http": 80, "https": 443}
# 引号包裹的 /api/... 路径字符串（内联脚本 / 外部 JS 均适用）
_JS_API_RE = re.compile(r"""['"`](/(?:api)/[^'"`\s<>\\]+)['"`]""")
# 引号包裹的绝对 URL，之后再筛同源且含 /api/
_JS_ABS_RE = re.compile(r"""['"`](https?://[^'"`\s<>\\]+)['"`]""")
_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
_SITEMAP_LINE_RE = re.compile(r"^\s*Sitemap\s*:\s*(\S+)\s*$", re.I | re.M)


def normalize_url(url: str) -> str:
    """URL 规范化（去重键）：scheme/host 小写、去默认端口与 fragment、
    查询参数按 (key, value) 排序、去尾斜杠（根路径保留 /）。"""
    p = urlparse((url or "").strip())
    scheme = (p.scheme or "http").lower()
    host = (p.hostname or "").lower()
    try:
        port = p.port
    except ValueError:
        port = None
    netloc = host
    if p.username:
        auth = p.username
        if p.password:
            auth += ":" + p.password
        netloc = f"{auth}@{netloc}"
    if port and port != _DEFAULT_PORTS.get(scheme):
        netloc = f"{netloc}:{port}"
    path = p.path or "/"
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    query = urlencode(sorted(parse_qsl(p.query, keep_blank_values=True)))
    return urlunparse((scheme, netloc, path, "", query, ""))


def _same_origin(url: str, origin: str) -> bool:
    """同源判定（scheme + host + 有效端口，默认端口等价）。"""
    a, b = urlparse(url), urlparse(origin)
    def key(p):
        scheme = (p.scheme or "http").lower()
        try:
            port = p.port or _DEFAULT_PORTS.get(scheme)
        except ValueError:
            port = None
        return scheme, (p.hostname or "").lower(), port
    return key(a) == key(b)


def extract_js_routes(text: str, base_url: str) -> list:
    """从 JS 文本提取 /api/ 路由字符串，返回同源绝对 URL（规范化、去重）。

    模板占位符（${id}、{id}）截断到占位符之前；尾部标点剥掉。
    """
    out = []
    seen = set()
    candidates = list(_JS_API_RE.findall(text or ""))
    candidates += [u for u in _JS_ABS_RE.findall(text or "")
                   if "/api/" in urlparse(u).path]
    for raw in candidates:
        raw = raw.strip().rstrip(".,;:)]}")
        raw = re.split(r"\$\{|\{", raw)[0]
        if "/api/" not in raw:
            continue
        full = normalize_url(urljoin(base_url, raw))
        if _same_origin(full, base_url) and full not in seen:
            seen.add(full)
            out.append(full)
    return out


def parse_sitemap_locs(text: str) -> list:
    """解析 sitemap XML 的 <loc>（正则提取，不走 XML 解析器，无 XXE 面）。"""
    return [_html.unescape(m.strip()) for m in _LOC_RE.findall(text or "")]


def parse_robots_sitemaps(text: str) -> list:
    """robots.txt 只读 Sitemap: 行（不解析 Disallow、不据此过滤路径）。"""
    return [m.strip() for m in _SITEMAP_LINE_RE.findall(text or "")]


class Crawler(BaseScanner):
    name = "crawler"
    passive = True   # 只是抓取页面，非侵入式

    def run(self):
        cfg = self.config
        seed = normalize_url(self.config.normalized_target())
        # 始终把种子 URL 自身登记为注入点（若带参数）
        self._register_url(seed)
        self.ctx.add_discovered_url(seed)

        if not cfg.crawl:
            log("SKIP", "爬虫已禁用，仅测试种子 URL")
            self._register_common_guess()
            return

        max_urls = max(1, int(getattr(cfg, "max_urls", 100) or 100))
        queue_cap = int(getattr(cfg, "crawl_queue_max", 0) or 0) \
            or max_urls * 5
        log("INFO", f"爬取站点 (最多访问 {max_urls} 个 URL, "
                    f"深度 {cfg.max_depth}, 队列上限 {queue_cap})...")
        # v14: --render 时先用无头浏览器取一次渲染后的 DOM（SPA 链接才能被发现）
        renderer = None
        try:
            from core.render import make_renderer
            renderer = make_renderer(cfg)
        except Exception as e:                    # noqa: BLE001
            log("WARN", f"渲染器初始化失败: {e}")
        queue = deque()
        visited = set()
        queued = set()
        dropped = 0

        def enqueue(url, depth):
            """规范化后入队；已访问/已排队/超总量上限则丢弃。"""
            nonlocal dropped
            norm = normalize_url(url)
            if norm in visited or norm in queued:
                return False
            if len(visited) + len(queue) >= queue_cap:
                dropped += 1
                return False
            queued.add(norm)
            queue.append((norm, depth))
            return True

        enqueue(seed, 0)
        if getattr(cfg, "crawl_sitemap", True):
            self._seed_from_sitemaps(seed, enqueue)
        visited_count = 0      # 全部已访问 URL（含非 HTML/失败）
        html_count = 0
        # 增量扫描（--incremental-db，默认关闭）：页面指纹未变的
        # 不再登记注入点/表单（后序模块只测变化页面），但仍跟随
        # 其链接以免漏掉新页面；种子页始终登记。
        incr_store = None
        incr_unchanged = 0
        if getattr(cfg, "incremental_db", None):
            try:
                from core.incremental import IncrementalStore
                incr_store = IncrementalStore(
                    cfg.incremental_db,
                    near_threshold=getattr(cfg, "incremental_near", None))
                log("INFO", f"增量扫描已启用：{cfg.incremental_db}"
                            f"（已登记 {incr_store.stats(cfg.normalized_target())['pages']} 页）")
            except Exception as e:               # noqa: BLE001
                log("WARN", f"增量指纹库打开失败，按全量扫描: {e}")
                incr_store = None

        while queue and visited_count < max_urls:
            url, depth = queue.popleft()
            queued.discard(url)
            if url in visited:
                continue
            visited.add(url)
            visited_count += 1     # 非 HTML / 失败也占 max_urls 名额

            r = self.get(url)
            if r is None:
                continue
            # 先登记、再按 Content-Type 决定是否解析链接：JSON 接口
            # （/api/users?id=1）等非 HTML 资源同样是注入点/越权
            # 对比目标，此前在登记前就 continue 把它们全丢了。
            # 注意 bool(r) 是 status<400，404/500 页面也要登记。
            unchanged = False
            if incr_store is not None and url != seed:
                try:
                    verdict = incr_store.check_response(
                        cfg.normalized_target(), url, r)
                    unchanged = not verdict.changed
                except Exception:                # noqa: BLE001
                    unchanged = False
            if unchanged:
                incr_unchanged += 1
            else:
                self._register_url(url)
                self.ctx.add_discovered_url(url)
            ctype = r.headers.get("Content-Type", "")
            is_js = ("javascript" in ctype or "ecmascript" in ctype
                     or urlparse(url).path.lower().endswith(".js"))
            if "text/html" not in ctype:
                # 外部 JS：提取 /api/ 路由登记入队（深度同普通链接）
                if is_js and depth < cfg.max_depth \
                        and getattr(cfg, "crawl_js_routes", True):
                    for route in extract_js_routes(r.text, url):
                        self.ctx.add_discovered_url(route)
                        enqueue(route, depth + 1)
                continue
            html_count += 1

            html = r.text
            if renderer is not None and depth == 0:
                rendered = renderer.html(url)
                if rendered and len(rendered) > len(html):
                    log("INFO", f"渲染后 DOM {len(rendered)} 字节"
                                f"（静态 {len(html)} 字节）")
                    html = rendered
            if not unchanged:
                self._register_forms(html, url)

            if depth < cfg.max_depth:
                for link in extract_links(html, url):
                    enqueue(link, depth + 1)
                # 内联 script 中的 /api/ 路由（href/src 之外）
                if getattr(cfg, "crawl_js_routes", True):
                    for route in extract_js_routes(html, url):
                        self.ctx.add_discovered_url(route)
                        enqueue(route, depth + 1)

        if renderer is not None:
            renderer.close()
        if incr_store is not None:
            if incr_unchanged:
                log("INFO", f"增量扫描：{incr_unchanged} 个页面未变化，"
                            "已跳过其注入点登记")
            incr_store.close()
        if dropped:
            log("WARN", f"队列总量上限 {queue_cap} 已达，丢弃 {dropped} 个链接")
        log("OK", f"爬取完成：访问 {visited_count} 个 URL"
                  f"（HTML {html_count} 个），"
                  f"{len(self.ctx.injection_points)} 个注入点")
        self.ctx.result.add("信息收集", "INFO",
                            f"爬虫发现 {len(self.ctx.injection_points)} 个可测试注入点",
                            confidence="信息")
        self._register_common_guess()

    def _seed_from_sitemaps(self, seed, enqueue, max_docs=5):
        """robots.txt 的 Sitemap: 行 + /sitemap.xml 作为种子来源。

        只取同源 sitemap 文档与同源 <loc>；sitemap 索引（loc 指向
        另一个 .xml）递归展开，最多抓 max_docs 个文档。抓取失败
        静默跳过（多数站点没有 sitemap）。种子深度记 1。
        """
        origin = urlunparse(urlparse(seed)._replace(path="/", query=""))
        docs = []
        robots = self.get(urljoin(origin, "/robots.txt"))
        if robots is not None and robots.status_code == 200:
            docs += [u for u in parse_robots_sitemaps(robots.text)
                     if _same_origin(u, seed)]
        docs.append(urljoin(origin, "/sitemap.xml"))
        seen_docs = set()
        seeded = 0
        while docs and len(seen_docs) < max_docs:
            doc = normalize_url(docs.pop(0))
            if doc in seen_docs:
                continue
            seen_docs.add(doc)
            r = self.get(doc)
            if r is None or r.status_code != 200:
                continue
            for loc in parse_sitemap_locs(r.text):
                if not _same_origin(loc, seed):
                    continue
                if urlparse(loc).path.lower().endswith(".xml") \
                        and "sitemap" in urlparse(loc).path.lower():
                    if normalize_url(loc) not in seen_docs:
                        docs.append(loc)
                    continue
                if enqueue(loc, 1):
                    seeded += 1
                    self.ctx.add_discovered_url(normalize_url(loc))
        if seeded:
            log("INFO", f"sitemap 种子新增 {seeded} 个 URL")

    def _register_url(self, url: str):
        params = url_params(url)
        if params:
            self.ctx.add_injection_point(strip_query(url), "GET", params, "url")

    def _register_forms(self, html: str, base: str):
        for form in extract_forms(html, base):
            action = form["action"] or base
            if form["inputs"]:
                self.ctx.add_injection_point(action, form["method"],
                                             form["inputs"], "form")

    def _register_common_guess(self):
        """当爬虫没发现任何带参 URL 时，退回到常见参数名猜测。"""
        if any(ip["source"] != "guess" for ip in self.ctx.injection_points):
            return
        seed = strip_query(normalize_url(self.config.normalized_target()))
        self.ctx.add_injection_point(seed, "GET", {"id": "1"}, "guess")
