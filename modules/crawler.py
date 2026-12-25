"""
轻量爬虫模块（发现 URL 与注入点）
Author: 火柴 | GitHub: huocai250
v4.0 新增：BFS 爬取同源页面，收集带参数的 URL 与表单，
          供 SQLi/XSS/LFI/重定向等模块测试真实攻击面。
"""
from collections import deque
from core.scanner import BaseScanner
from core.colors import log
from utils.http import extract_links, extract_forms, url_params, strip_query


class Crawler(BaseScanner):
    name = "crawler"
    passive = True   # 只是抓取页面，非侵入式

    def run(self):
        cfg = self.config
        # 始终把种子 URL 自身登记为注入点（若带参数）
        self._register_url(self.config.normalized_target())
        self.ctx.add_discovered_url(self.config.normalized_target())

        if not cfg.crawl:
            log("SKIP", "爬虫已禁用，仅测试种子 URL")
            self._register_common_guess()
            return

        log("INFO", f"爬取站点 (最多 {cfg.max_urls} 个页面, 深度 {cfg.max_depth})...")
        # v14: --render 时先用无头浏览器取一次渲染后的 DOM（SPA 链接才能被发现）
        renderer = None
        try:
            from core.render import make_renderer
            renderer = make_renderer(cfg)
        except Exception as e:                    # noqa: BLE001
            log("WARN", f"渲染器初始化失败: {e}")
        seed = self.config.normalized_target()
        queue = deque([(seed, 0)])
        visited = set()
        page_count = 0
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

        while queue and page_count < cfg.max_urls:
            url, depth = queue.popleft()
            norm = url.split("#")[0]
            if norm in visited:
                continue
            visited.add(norm)

            r = self.get(norm)
            if r is None:
                continue
            # 先登记、再按 Content-Type 决定是否解析链接：JSON 接口
            # （/api/users?id=1）等非 HTML 资源同样是注入点/越权
            # 对比目标，此前在登记前就 continue 把它们全丢了。
            # 注意 bool(r) 是 status<400，404/500 页面也要登记。
            unchanged = False
            if incr_store is not None and norm != seed.split("#")[0]:
                try:
                    verdict = incr_store.check_response(
                        cfg.normalized_target(), norm, r)
                    unchanged = not verdict.changed
                except Exception:                # noqa: BLE001
                    unchanged = False
            if unchanged:
                incr_unchanged += 1
            else:
                self._register_url(norm)
                self.ctx.add_discovered_url(norm)
            if "text/html" not in r.headers.get("Content-Type", ""):
                continue
            page_count += 1

            html = r.text
            if renderer is not None and depth == 0:
                rendered = renderer.html(norm)
                if rendered and len(rendered) > len(html):
                    log("INFO", f"渲染后 DOM {len(rendered)} 字节"
                                f"（静态 {len(html)} 字节）")
                    html = rendered
            if not unchanged:
                self._register_forms(html, norm)

            if depth < cfg.max_depth:
                for link in extract_links(html, norm):
                    if link not in visited:
                        queue.append((link, depth + 1))

        if renderer is not None:
            renderer.close()
        if incr_store is not None:
            if incr_unchanged:
                log("INFO", f"增量扫描：{incr_unchanged} 个页面未变化，"
                            "已跳过其注入点登记")
            incr_store.close()
        log("OK", f"爬取完成：{page_count} 个页面，"
                  f"{len(self.ctx.injection_points)} 个注入点")
        self.ctx.result.add("信息收集", "INFO",
                            f"爬虫发现 {len(self.ctx.injection_points)} 个可测试注入点",
                            confidence="信息")
        self._register_common_guess()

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
        seed = strip_query(self.config.normalized_target())
        self.ctx.add_injection_point(seed, "GET", {"id": "1"}, "guess")
