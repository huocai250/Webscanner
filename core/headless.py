"""
Headless / JavaScript 模板执行器（优化项 3，可选依赖 Playwright）。

执行 pocs/unsupported/ 下的 nuclei headless:/javascript: 模板中
**能在浏览器页面上下文里安全执行的子集**：

  - headless 模板：navigate / waitload / script / click / wait 步骤
    + word/regex/dsl matcher 判定（2 个模板均属此类）；
  - javascript 模板：仅「简单脚本」——页面上下文里求值、无
    require('nuclei/...')、无原始网络（net.Open/SendHex）、无
    interactsh/OOB 依赖。pocs/unsupported 里现有的 3 个 javascript
    模板（WebLogic T3、Tomcat Tribes、Check Point IKEv1）都是
    nuclei JS 运行时里的网络利用脚本，不属于浏览器脚本，
    本执行器明确跳过并说明原因，绝不照单执行利用载荷。

安全边界：
  - 只导航到传入 target 同 host:port 的 URL，跨源导航直接拒绝；
    真实 Playwright 下还注册 route 守卫，拦截发往其它 host 的请求；
  - 单模板超时控制（导航/脚本/等待都吃 timeout）；
  - 无 playwright 时优雅跳过：每条结果 status="skipped" 并带
    安装提示，不抛异常、不假装跑过；
  - 本模块不自动接入扫描流程（不改 main.py / 默认行为），
    由调用方显式构造 HeadlessRunner 使用；passive 模式下
    调用方不应调用（浏览器导航是主动行为）。

测试注入点：HeadlessRunner(browser_factory=...) 可传 mock，
factory() 返回带 new_page()/close() 的 browser-like 对象，
page 需 goto/wait_for_load_state/evaluate/content。
Author: 火柴 | GitHub: huocai250
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UNSUPPORTED_DIR = os.path.join(ROOT, "pocs", "unsupported")

INSTALL_HINT = ("未安装 playwright，headless 模板已跳过："
                "pip install playwright && playwright install chromium")

# javascript 模板里出现这些特征 = 依赖 nuclei JS 运行时/原始网络/OOB，
# 不是浏览器页面脚本，拒绝执行。
_UNSAFE_JS_PATTERNS = (
    (r"require\s*\(", "require()（nuclei JS 运行时模块）"),
    (r"nuclei/", "nuclei/* 运行时模块"),
    (r"\bnet\s*\.\s*Open\b", "net.Open 原始网络连接"),
    (r"SendHex|RecvString|\.Send\s*\(", "原始 socket 收发"),
    (r"interactsh|oast", "interactsh/OOB 回连依赖"),
    (r"\bExport\s*\(", "nuclei Export()"),
    (r"isPortOpen|isUDPPortOpen", "nuclei 端口预检"),
    (r"\bprocess\s*\.", "Node process 对象"),
    (r"\bfetch\s*\(|XMLHttpRequest|WebSocket", "脚本自发网络请求"),
    (r"\beval\s*\(|\bFunction\s*\(", "eval/Function 动态执行"),
)


def playwright_available() -> bool:
    """只探活不导入（导入 playwright 本身不轻）。"""
    try:
        return importlib.util.find_spec("playwright") is not None
    except Exception:
        return False


def install_hint() -> str:
    return INSTALL_HINT


def template_protocol(tpl) -> str:
    """headless / javascript / http / unknown。"""
    if not isinstance(tpl, dict):
        return "unknown"
    if tpl.get("headless"):
        return "headless"
    if tpl.get("javascript"):
        return "javascript"
    if tpl.get("http") or tpl.get("requests"):
        return "http"
    return "unknown"


def load_unsupported_templates(directory: str = None) -> list:
    """加载 pocs/unsupported/ 下全部 YAML 模板（只读，不进索引）。"""
    from core.poc_engine import load_poc_dirs
    d = directory or UNSUPPORTED_DIR
    if not os.path.isdir(d):
        return []
    return load_poc_dirs([d], index_file=None, use_index=False)


def unsupported_summary(directory: str = None) -> dict:
    """{协议: [模板 id]}，供汇报/清单展示。"""
    out = {}
    for tpl in load_unsupported_templates(directory):
        out.setdefault(template_protocol(tpl), []).append(tpl.get("id", "?"))
    return out


def javascript_blockers(code: str, args: dict = None,
                        pre_condition: str = "") -> list:
    """简单脚本准入检查：返回拒绝原因列表，空 = 可在页面上下文执行。"""
    reasons = []
    blob = f"{pre_condition or ''}\n{code or ''}"
    for pattern, label in _UNSAFE_JS_PATTERNS:
        if re.search(pattern, blob):
            reasons.append(label)
    for k, v in (args or {}).items():
        if "interactsh" in str(v):
            reasons.append(f"args.{k} 依赖 interactsh-url")
    if not str(code or "").strip():
        reasons.append("空脚本")
    return reasons


def is_simple_javascript(code: str, args: dict = None,
                         pre_condition: str = "") -> bool:
    return not javascript_blockers(code, args, pre_condition)


@dataclass
class HeadlessResult:
    template_id: str
    protocol: str
    # matched / not_matched / skipped / error
    status: str
    matched: bool = False
    reason: str = ""
    evidence: str = ""
    url: str = ""
    outputs: dict = field(default_factory=dict)


def _stringify(value) -> str:
    """脚本返回值转 matcher 可比对的文本（bool -> true/false 小写，
    与 nuclei word matcher 的写法对齐，如 RevealJS 模板查 "true"）。"""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        try:
            return json.dumps(value, ensure_ascii=False)
        except Exception:
            return str(value)
    return str(value)


def evaluate_matchers(matchers, outputs: dict,
                      matchers_condition: str = "or") -> bool:
    """纯函数 matcher 判定：word/regex/dsl/status，支持 part/negative/
    condition。outputs 是 {part名: 文本}，缺省 part=body。
    无 matcher 或未知类型一律不命中（不假阳性）。"""
    matchers = [m for m in (matchers or []) if isinstance(m, dict)]
    if not matchers:
        return False
    results = [_match_one(m, outputs or {}) for m in matchers]
    if str(matchers_condition or "or").lower() == "and":
        return all(results)
    return any(results)


def _match_one(m: dict, outputs: dict) -> bool:
    mtype = str(m.get("type") or "").strip().lower()
    part = str(m.get("part") or "body")
    hay = _stringify(outputs.get(part, ""))
    cond = str(m.get("condition", "or")).lower()
    neg = bool(m.get("negative", False))

    def _list(v):
        if v is None or v == "":
            return []
        return list(v) if isinstance(v, (list, tuple)) else [v]

    if mtype == "word":
        words = [str(w) for w in _list(m.get("words"))]
        if not words:
            return False
        if m.get("case-insensitive"):
            hay, words = hay.lower(), [w.lower() for w in words]
        checks = [w in hay for w in words]
        ok = all(checks) if cond == "and" else any(checks)
    elif mtype == "regex":
        pats = [str(p) for p in _list(m.get("regex"))]
        if not pats:
            return False
        flags = re.I if m.get("case-insensitive") else 0
        checks = []
        for p in pats:
            try:
                checks.append(bool(re.search(p, hay, flags)))
            except re.error:
                checks.append(False)
        ok = all(checks) if cond == "and" else any(checks)
    elif mtype == "dsl":
        exprs = [str(e) for e in _list(m.get("dsl"))]
        if not exprs:
            return False
        from core.poc_engine import dsl_match
        fields = {k: _stringify(v) for k, v in outputs.items()}
        fields.setdefault("body", hay)
        checks = [dsl_match(e, fields) for e in exprs]
        ok = all(checks) if cond == "and" else any(checks)
    elif mtype == "status":
        wanted = []
        for c in _list(m.get("status")):
            try:
                wanted.append(int(c))
            except (TypeError, ValueError):
                pass
        if not wanted:
            return False
        try:
            ok = int(outputs.get("status_code", -1)) in wanted
        except (TypeError, ValueError):
            return False
    else:
        return False
    return (not ok) if neg else ok


def render_vars(text, target: str, args: dict = None) -> str:
    """替换 {{BaseURL}}/{{RootURL}}/{{Hostname}}/{{Host}} 与 args 占位。"""
    if not isinstance(text, str):
        return text
    p = urlparse(target)
    root = f"{p.scheme}://{p.netloc}"
    values = {
        "BaseURL": target.rstrip("/"), "baseURL": target.rstrip("/"),
        "RootURL": root, "root_url": root,
        "Hostname": p.netloc, "Host": p.hostname or "",
        "hostname": p.hostname or "",
    }
    for k, v in (args or {}).items():
        values[str(k)] = str(v)
    out = text
    for k, v in values.items():
        out = out.replace("{{" + k + "}}", v).replace("{{ " + k + " }}", v)
    return out


def _effective_port(p) -> int:
    if p.port:
        return p.port
    return 443 if (p.scheme or "").lower() == "https" else 80


def url_allowed(url: str, target: str) -> bool:
    """只允许与 target 同 host:port 的 http/https URL。"""
    try:
        u, t = urlparse(url), urlparse(target)
    except Exception:
        return False
    if (u.scheme or "").lower() not in ("http", "https"):
        return False
    return ((u.hostname or "").lower() == (t.hostname or "").lower()
            and _effective_port(u) == _effective_port(t))


class HeadlessRunner:
    """对单个 target 执行 headless / 简单 javascript 模板。"""

    def __init__(self, target: str, timeout: float = 15.0,
                 browser_factory=None, headless: bool = True):
        self.target = str(target or "").rstrip("/")
        self.timeout = max(1.0, float(timeout or 15.0))
        self.browser_factory = browser_factory
        self.headless = headless

    # ---- 对外 API ----
    def run_templates(self, templates) -> list:
        return [self.run_template(t) for t in (templates or [])]

    def run_unsupported(self, directory: str = None) -> list:
        """跑 pocs/unsupported/ 全部 5 个模板（能跑的跑、不能的跳过说明）。"""
        return self.run_templates(load_unsupported_templates(directory))

    def run_template(self, tpl) -> HeadlessResult:
        tpl_id = str((tpl or {}).get("id") or "?")
        proto = template_protocol(tpl)
        if proto == "headless":
            blocks = tpl.get("headless") or []
        elif proto == "javascript":
            blocks = tpl.get("javascript") or []
            # 先做准入检查：网络利用类脚本即使装了 playwright 也拒绝
            for block in blocks:
                if not isinstance(block, dict):
                    continue
                blockers = javascript_blockers(
                    block.get("code", ""), block.get("args") or {},
                    block.get("pre-condition", ""))
                if blockers:
                    return HeadlessResult(
                        tpl_id, proto, "skipped",
                        reason=("javascript 模板依赖 nuclei JS 运行时/"
                                "原始网络，不在浏览器执行子集内："
                                + "、".join(blockers)),
                        url=self.target)
        else:
            return HeadlessResult(
                tpl_id, proto, "skipped",
                reason=f"协议 {proto} 不归 headless 执行器（http 走 core/poc_engine）",
                url=self.target)
        if self.browser_factory is None and not playwright_available():
            return HeadlessResult(tpl_id, proto, "skipped",
                                  reason=INSTALL_HINT, url=self.target)
        try:
            return self._run_with_browser(tpl, proto, blocks)
        except Exception as exc:            # 浏览器层任何失败都不外抛
            return HeadlessResult(tpl_id, proto, "error",
                                  reason=f"{type(exc).__name__}: {exc}",
                                  url=self.target)

    # ---- 浏览器层 ----
    def _open_browser(self):
        """返回 (browser, cleanup_callable)。mock factory 优先。"""
        if self.browser_factory is not None:
            browser = self.browser_factory()
            return browser, (lambda: _safe_close(browser))
        from playwright.sync_api import sync_playwright
        pw = sync_playwright().start()
        try:
            browser = pw.chromium.launch(headless=self.headless)
        except Exception:
            try:
                pw.stop()
            except Exception:
                pass
            raise

        def _cleanup():
            _safe_close(browser)
            try:
                pw.stop()
            except Exception:
                pass
        return browser, _cleanup

    def _run_with_browser(self, tpl, proto, blocks) -> HeadlessResult:
        tpl_id = str(tpl.get("id") or "?")
        deadline = time.monotonic() + self.timeout * max(1, len(blocks))
        browser, cleanup = self._open_browser()
        outputs = {}
        last_url = self.target
        try:
            page = browser.new_page()
            if hasattr(page, "set_default_timeout"):
                page.set_default_timeout(int(self.timeout * 1000))
            self._install_route_guard(page)
            matched_any = False
            for block in blocks:
                if not isinstance(block, dict):
                    continue
                if time.monotonic() > deadline:
                    return HeadlessResult(
                        tpl_id, proto, "error", reason="模板执行超时",
                        url=last_url, outputs=outputs)
                if proto == "headless":
                    last_url = self._run_headless_block(
                        page, block, outputs, last_url)
                else:
                    last_url = self._run_javascript_block(
                        page, block, outputs)
                if evaluate_matchers(block.get("matchers"), outputs,
                                     block.get("matchers-condition", "or")):
                    matched_any = True
                    break
            return HeadlessResult(
                tpl_id, proto,
                "matched" if matched_any else "not_matched",
                matched=matched_any,
                reason="matcher 命中" if matched_any else "matcher 未命中",
                evidence=(f"{proto} @ {last_url} outputs="
                          f"{ {k: str(v)[:80] for k, v in outputs.items()} }"),
                url=last_url, outputs=outputs)
        finally:
            cleanup()

    def _install_route_guard(self, page):
        """真实 Playwright：拦截发往 target 之外 host 的请求。
        mock page 无 route 方法时跳过（导航层仍有 url_allowed 校验）。"""
        route = getattr(page, "route", None)
        if not callable(route):
            return
        target = self.target

        def _handler(rt):
            try:
                url = rt.request.url
            except Exception:
                url = ""
            if url.startswith(("data:", "blob:", "about:")) \
                    or url_allowed(url, target):
                rt.continue_()
            else:
                rt.abort()
        try:
            route("**/*", _handler)
        except Exception:
            pass

    def _goto(self, page, url: str) -> str:
        url = render_vars(url, self.target)
        if not url_allowed(url, self.target):
            raise ValueError(f"拒绝跨源导航（只允许 target 同 host:port）: {url}")
        resp = page.goto(url, timeout=int(self.timeout * 1000))
        status = getattr(resp, "status", None)
        return url, status

    def _capture_body(self, page, outputs):
        try:
            outputs["body"] = page.content() or ""
        except Exception:
            outputs.setdefault("body", "")

    def _run_headless_block(self, page, block, outputs, last_url) -> str:
        for step in block.get("steps") or []:
            if not isinstance(step, dict):
                continue
            action = str(step.get("action") or "").lower()
            args = step.get("args") or {}
            if action == "navigate":
                last_url, status = self._goto(
                    page, str(args.get("url") or self.target))
                if status is not None:
                    outputs["status_code"] = status
            elif action == "waitload":
                try:
                    page.wait_for_load_state(
                        "networkidle", timeout=int(self.timeout * 1000))
                except Exception:
                    page.wait_for_load_state(
                        "load", timeout=int(self.timeout * 1000))
            elif action == "script":
                code = str(args.get("code") or "")
                blockers = javascript_blockers(code)
                if blockers:
                    raise ValueError("script 步骤含不允许的特征: "
                                     + "、".join(blockers))
                name = str(step.get("name") or args.get("name") or "script")
                outputs[name] = _stringify(page.evaluate(code))
            elif action == "click":
                selector = str(args.get("selector") or "")
                if selector and hasattr(page, "click"):
                    page.click(selector, timeout=int(self.timeout * 1000))
            elif action in ("wait", "sleep"):
                secs = min(float(args.get("duration", 1) or 1), self.timeout)
                if hasattr(page, "wait_for_timeout"):
                    page.wait_for_timeout(int(secs * 1000))
                else:
                    time.sleep(secs)
            else:
                # screenshot/setheader 等未实现动作：跳过不报错，
                # matcher 仍按已采集 outputs 判定。
                continue
            self._capture_body(page, outputs)
        return last_url

    def _run_javascript_block(self, page, block, outputs) -> str:
        # 简单脚本在 target 页面上下文求值（先导航到 target）
        url, status = self._goto(page, self.target)
        if status is not None:
            outputs["status_code"] = status
        code = str(block.get("code") or "").strip()
        args = {k: v for k, v in (block.get("args") or {}).items()
                if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", str(k))}
        rendered = {k: render_vars(str(v), self.target, args)
                    for k, v in args.items()}
        expr = _wrap_script(code, rendered)
        result = page.evaluate(expr)
        # nuclei javascript matcher 无 part 时匹配脚本返回值，
        # 页面 HTML 另存 part=page，不覆盖 body。
        outputs["body"] = _stringify(result)
        outputs["result"] = outputs["body"]
        try:
            outputs["page"] = page.content() or ""
        except Exception:
            outputs["page"] = ""
        return url


def _wrap_script(code: str, args: dict) -> str:
    """把简单脚本包成 page.evaluate 可执行形态，并注入标量 args。

    - 箭头函数/函数表达式：原样（args 不注入，避免破坏形态）；
    - 含 return 的语句块：包成 () => { const..; <code> }；
    - 单表达式：包成 () => { const..; return (<code>); }。
    """
    stripped = code.strip()
    if stripped.startswith("(") or stripped.startswith("function") \
            or "=>" in stripped.split("{", 1)[0]:
        return stripped
    decls = "".join(f"const {k} = {json.dumps(v)};\n"
                    for k, v in args.items())
    if re.search(r"\breturn\b", stripped) or ";" in stripped:
        return "() => {\n" + decls + stripped + "\n}"
    return "() => {\n" + decls + "return (" + stripped + ");\n}"


def _safe_close(obj):
    try:
        obj.close()
    except Exception:
        pass


def run_headless_templates(target: str, templates, timeout: float = 15.0,
                           browser_factory=None) -> list:
    """便捷入口：对 target 跑一组 headless/javascript 模板。"""
    return HeadlessRunner(target, timeout=timeout,
                          browser_factory=browser_factory
                          ).run_templates(templates)
