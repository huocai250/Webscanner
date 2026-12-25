"""
XSS 检测模块（反射型 / SSTI / DOM 分析）
Author: 火柴 | GitHub: huocai250
v4.0: 测试真实注入点 + 并发；使用唯一标记降低误报
"""
from core.baseline import confirm_arith
from core.scanner import BaseScanner
from core.colors import log
from utils.http import build_url

# 用唯一标记包裹，避免把页面里本就存在的 alert(1) 误判
MARK = "xss8931"

REFLECTED_PAYLOADS = [
    f'<script>alert("{MARK}")</script>',
    f'"><script>alert("{MARK}")</script>',
    f"'><script>alert(\"{MARK}\")</script>",
    f'<img src=x onerror=alert("{MARK}")>',
    f'"><svg/onload=alert("{MARK}")>',
    f'<details open ontoggle=alert("{MARK}")>',
]

# SSTI 语法模板（前缀, 后缀, 引擎）：验证时填随机四位数乘法，
# 乘积 7~8 位且连打两组——此前 {{7*7}} 看到页面里天然的 "49"
# 就报 CRITICAL（价格/计数/分页里到处是 49）。
SSTI_TEMPLATES = [
    ("{{", "}}", "Jinja2/Twig"),
    ("${", "}", "FreeMarker/Thymeleaf"),
    ("#{", "}", "Ruby ERB/Slim"),
    ("<%=", "%>", "EJS/ERB"),
]
# 兼容旧引用（registry 统计等）：仍登记模板集合
SSTI_PAYLOADS = {f"{pre}7*7{suf}": "49" for pre, suf, _ in SSTI_TEMPLATES}

DOM_INDICATORS = [
    "document.write", "innerHTML", "outerHTML",
    "eval(", "setTimeout(", "setInterval(",
    "document.location", "window.location",
    "document.URL", "document.documentURI",
]

COMMON_PARAMS = ["q", "search", "keyword", "name", "input", "value",
                 "message", "comment", "text", "query", "s", "term",
                 "title", "content", "desc", "description", "msg"]


class XSSScanner(BaseScanner):
    name = "xss"

    def run(self):
        log("INFO", "XSS 检测（反射型 / SSTI / DOM，并发）...")
        base = self.baseline()
        if base is not None:
            self._check_dom(base.text)

        targets = self.injection_targets(COMMON_PARAMS)
        if not targets:
            log("SKIP", "无可测试参数")
            return
        log("INFO", f"共 {len(targets)} 个参数点待测")
        self.map(self._test_param, targets)

    def _req(self, method, url, params):
        if method == "POST":
            return self.post(url, data=params)
        return self.get(build_url(url, params))

    def _test_param(self, target):
        url, method, params, pname = target
        # 基线：原始参数响应（反射/SSTI 都与之比对）
        base = self._req(method, url, dict(params))
        base_text = (base.text or "") if base is not None else ""
        # 反射型
        for payload in REFLECTED_PAYLOADS:
            if payload in base_text:
                continue            # 基线本就有，不是本次反射
            test = dict(params); test[pname] = payload
            r = self._req(method, url, test)
            if r is not None and payload in r.text and not self._is_encoded(payload, r.text):
                log("VULN", f"[反射型XSS] 参数: {pname} | {payload[:40]}")
                self.add("XSS", "HIGH",
                         f"[反射型XSS] 参数 '{pname}' 未过滤直接输出",
                         f"Payload: {payload} @ {url}", url=url)
                break
        # SSTI：随机大数乘法双轮确认（乘积不在基线、探针未回显）
        def send(payload):
            test = dict(params); test[pname] = payload
            r = self._req(method, url, test)
            return (r.text or "") if r is not None else None

        for prefix, suffix, engine in SSTI_TEMPLATES:
            proofs = confirm_arith(
                send, lambda a, b, p=prefix, s=suffix: f"{p}{a}*{b}{s}",
                baseline=base_text)
            if proofs:
                detail = ", ".join(f"{a}*{b}={prod}"
                                   for a, b, prod in proofs)
                log("VULN", f"[SSTI] 参数: {pname} | {detail}")
                self.add("SSTI", "CRITICAL",
                         f"[模板注入] 参数 '{pname}' 存在服务端模板注入"
                         f"（{engine} 语法，随机乘法双轮求值确认）",
                         f"Payload: {prefix}a*b{suffix} 求值: {detail} "
                         f"@ {url}", url=url, confidence="确认")
                return f"ssti:{pname}@{url}"
        return None

    def _check_dom(self, html):
        found = [i for i in DOM_INDICATORS if i in html]
        if len(found) >= 2:
            log("WARN", f"页面存在 DOM XSS 风险点: {', '.join(found[:4])}")
            self.add("XSS", "LOW",
                     f"页面存在可能的 DOM XSS 风险: {', '.join(found[:4])}",
                     url=self.target, confidence="疑似")

    def _is_encoded(self, payload, text):
        encoded = payload.replace("<", "&lt;").replace(">", "&gt;")
        return encoded in text and payload not in text
