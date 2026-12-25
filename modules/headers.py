"""
HTTP 安全头检测模块
Author: 火柴 | GitHub: huocai250
v4.0 : 使用基线缓存
v12.1: 跨模块去重与误报修复
       - 只保留「本条模块负责」的四个头，Referrer-Policy/Permissions-Policy/
         COOP/CORP 交给 headerpolicy，避免同一缺失报两遍
       - 非 HTTPS 目标不再要求 HSTS（纯 HTTP 站点没有 HSTS 是正常的）
       - 移除早已废弃的 X-XSS-Protection 检查
       - Cookie 改用完整的 Set-Cookie 列表解析（同名不同 Path 不再漏报）
"""
from urllib.parse import urlparse

from core.scanner import BaseScanner
from core.colors import log
from utils.http import iter_set_cookies

# 缺失即记录的安全头（tag 用于跨模块语义去重）
SECURITY_HEADERS = {
    "Strict-Transport-Security": ("HIGH",   "缺少 HSTS，存在协议降级/中间人风险"),
    "Content-Security-Policy":   ("HIGH",   "缺少 CSP，XSS 与内容注入缺少纵深防御"),
    "X-Frame-Options":           ("MEDIUM", "缺少 X-Frame-Options，页面可被 iframe 嵌套（点击劫持）"),
    "X-Content-Type-Options":    ("LOW",    "缺少 X-Content-Type-Options，浏览器可能 MIME 嗅探"),
}

LEAK_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version",
                "X-Generator", "X-Runtime", "X-Debug-Token"]


class HeaderChecker(BaseScanner):
    name = "headers"
    passive = True

    def run(self):
        log("INFO", "检测 HTTP 安全头...")
        r = self.baseline()
        if r is None:
            log("WARN", "无法获取响应头")
            return
        self._check_missing(r)
        self._check_leak(r)
        self._check_cookie(r)

    def _check_missing(self, r):
        scheme = urlparse(self.target).scheme.lower()
        for header, (severity, desc) in SECURITY_HEADERS.items():
            if header.lower() == "strict-transport-security" and scheme != "https":
                log("SKIP", "目标非 HTTPS，跳过 HSTS 缺失判定")
                continue
            if header not in r.headers:
                log("WARN", f"缺少安全头: {header}")
                self.add("安全头缺失", severity, desc, url=self.target,
                         tag=f"hdr:{header.lower()}")
            else:
                log("OK", f"{header}: {r.headers[header][:80]}")

    def _check_leak(self, r):
        for h in LEAK_HEADERS:
            if h in r.headers:
                log("WARN", f"信息泄露头: {h} = {r.headers[h]}")
                self.add("信息泄露", "LOW",
                         f"响应头暴露版本信息: {h}={r.headers[h]}",
                         url=self.target, tag=f"leak:{h.lower()}")

    def _check_cookie(self, r):
        cookies = iter_set_cookies(r)
        if not cookies:
            return
        for name, _value, attrs in cookies:
            issues = []
            if "secure" not in attrs:
                issues.append("缺少 Secure 标志")
            if "httponly" not in attrs:
                issues.append("缺少 HttpOnly 标志")
            if "samesite" not in attrs:
                issues.append("缺少 SameSite 属性")
            if not issues:
                log("OK", f"Cookie [{name}] 标志完整")
                continue
            log("WARN", f"Cookie [{name}] 安全问题: {', '.join(issues)}")
            self.add("Cookie 安全", "MEDIUM",
                     f"Cookie '{name}' 安全配置不当: {', '.join(issues)}",
                     evidence="; ".join(f"{k}={v}" for k, v in attrs.items())[:200],
                     url=self.target, tag=f"cookie:{name}")
