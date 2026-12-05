"""
渲染爬虫支持（可选依赖 Playwright，v14）

纯 requests 爬虫看不到 JS 动态渲染出来的链接与表单，SPA 站点常常只爬到一个空壳。
装上 playwright 后，`--render` 会用无头 Chromium 取一次渲染后的 DOM，
把 <a>/<form> 交给原有解析器，后续模块照旧。

没装依赖时不是崩溃，而是明确告诉你装什么、并回退到静态抓取。
Author: 火柴 | GitHub: huocai250
"""
import threading

_LOCK = threading.Lock()
_STATE = {"browser": None, "failed": False}


def available() -> bool:
    try:
        import playwright  # noqa: F401
        return True
    except Exception:
        return False


def install_hint() -> str:
    return "pip install playwright && playwright install chromium"


class Renderer:
    """懒启动的无头浏览器；一次扫描内复用，close() 时统一释放。"""

    def __init__(self, timeout: float = 15.0, user_agent: str = ""):
        self.timeout = timeout
        self.user_agent = user_agent
        self._pw = None
        self._browser = None

    def _ensure(self):
        with _LOCK:
            if self._browser is not None:
                return self._browser
            if _STATE["failed"]:
                return None
            from playwright.sync_api import sync_playwright
            self._pw = sync_playwright().start()
            self._browser = self._pw.chromium.launch(headless=True)
            _STATE["browser"] = self._browser
            return self._browser

    def html(self, url: str) -> str:
        browser = self._ensure()
        if browser is None:
            return ""
        ctx = browser.new_context(
            ignore_https_errors=True,
            user_agent=self.user_agent or None,
            viewport={"width": 1366, "height": 900},
        )
        try:
            page = ctx.new_page()
            page.goto(url, wait_until="networkidle",
                      timeout=int(self.timeout * 1000))
            page.wait_for_timeout(600)          # 给前端框架补一次渲染
            return page.content()
        except Exception:
            return ""
        finally:
            try:
                ctx.close()
            except Exception:
                pass

    def close(self):
        global _STATE
        try:
            if self._browser is not None:
                self._browser.close()
            if self._pw is not None:
                self._pw.stop()
        except Exception:
            pass
        finally:
            self._browser = None
            self._pw = None
            _STATE["browser"] = None


def make_renderer(cfg):
    """按配置构造渲染器；不可用时返回 None（调用方回退静态抓取）。"""
    if not getattr(cfg, "render", False):
        return None
    if not available():
        from core.colors import log
        log("WARN", f"--render 需要 Playwright：{install_hint()}（本次回退静态抓取）")
        _STATE["failed"] = True
        return None
    from core.colors import log
    log("INFO", "渲染爬虫已启用（无头 Chromium）")
    return Renderer(timeout=getattr(cfg, "timeout", 15.0) or 15.0,
                    user_agent=getattr(cfg, "user_agent", ""))
