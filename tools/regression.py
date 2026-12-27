#!/usr/bin/env python3
"""真实场景回归与误报量化（优化项 1）。

在 Webscanner 内建多站点场景，自动起 127.0.0.1 随机端口的本地服务，
跑检测模块子集，统计检出率 / 误报率 / 漏报，输出 Markdown + JSON 量化表。

场景（内置扩充靶场，不改 ~/workspace/webscanner-lab）:
  vuln       有洞站：报错 SQLi / 反射 XSS / SSTI / .env+.git 暴露 / 目录列表
  safe       安全站：参数化查询、反射转义、安全头齐全、敏感路径 404
  trap       陷阱站：正常文章页含 49 / Error / MySQL 报错文案引用 /
             {{7*7}} 字面量 / DEBUG = True 教程 / "Index of /" 提及，
             参数反射已转义 —— 全部是误报诱饵，预期零相关发现
  spa-trap   捕获式 SPA：任意路径 200 返回同一壳（含 49/Error/MySQL 字样），
             测软 404 / 敏感文件签名误报
  mixed      混合站：一个真 XSS + 陷阱文章 + 安全搜索，测混合精度
  soft404    软 404 陷阱：未知路径 200 返回友好「页面不存在」页（含诱饵
             字样、转义反射），敏感路径也走软 404，预期零相关发现
  waf-block  WAF 拦截页陷阱：探针特征/敏感路径一律 403 拦截页（含
             SQL/Error 诱饵文案），正常页转义反射，预期零相关发现
  docs-trap  文档页陷阱：教程文档含 DB_PASSWORD 示例/{{7*7}}/DEBUG
             代码块与 /api/ 端点说明，但无真实规范/凭据，预期零发现
  spa-fallback SPA history 兜底：页面路由回壳、/api/ 与敏感文件真 404，
             壳内 script 含 /api/ 路由，预期零相关发现
  jitter     时延抖动：真 XSS + 参数化查询，每请求按 URL 哈希确定性
             抖动 0~120ms，测时间型误报与检出稳定性

也可复用外部靶场（只读导入，不修改它）:
  python tools/regression.py --lab-dir ~/workspace/webscanner-lab
  -> 额外跑 lab-vuln / lab-trap / lab-safe 三个场景（lab.py 的 Handler）。

量化口径（写进报告，避免数字无定义）:
  TP  命中的预期漏洞数（一条预期被 >=1 条发现命中记 1）
  FN  未命中的预期漏洞数（漏报清单逐条列出）
  FP  相关类别发现中既不命中预期、也不在 allowed（已知真阳性但未单列
      预期）里的条数；safe/trap/spa-trap 上任何相关发现都是 FP
  TN  负例检查面：每场景声明 negative_checks（诱饵面数量），
      TN = max(0, negative_checks - FP)，误报率 = FP / (FP + TN)
  检出率 = TP / (TP + FN)；精确率 = TP发现数 / (TP发现数 + FP)
  非相关类别（如安全头缺失类配置提示）不计 TP/FP，单独记 ignored。

扫描子集默认 exploit=False（纯检测，不做 UNION 取数等利用；--exploit
可开正常利用模式）。--passive 透传 ScanConfig.passive，只跑被动模块，
语义与 CLI 一致。仅绑定 127.0.0.1，不对任何外部目标发请求。

用法:
  python tools/regression.py                 # 全部内置场景
  python tools/regression.py --scenario trap --scenario safe
  python tools/regression.py --kind trap     # 按类别
  python tools/regression.py --out /tmp/reg  # 输出目录（默认 regression-out）
  python tools/regression.py --list
  python tools/regression.py --min-recall 0.8 --max-fp 0   # 门禁，超标退出 1
  python tools/regression.py --ci-gate "recall>=0.8,fp_rate<=0.05,fp<=0"
  python tools/regression.py --ci-gate    # 缺省门槛 recall>=0.8,fp_rate<=0.05
  # --ci-gate 可重复、逗号分隔；指标 recall/fp_rate/precision/fp/fn/tp/
  # negative_fp_scenarios/requests/elapsed，运算符 >= <= > < == !=；
  # 任一不达标退出 1，表达式非法退出 2。旧 --min-recall/--max-fp 保留。

按模块 FP/FN：预期可显式标 module，FP 按发现类别映射到产出模块
（CATEGORY_MODULE，如 SQL 注入->sqli、文件暴露->sensitive；SSTI 由
xss 模块产出）。模块 FP 率分母为其参与场景的负例面之和（每模块
面对同一诱饵面），FN 率 = FN/(TP+FN)。
Author: 火柴 | GitHub: huocai250
"""
import argparse
import hashlib
import html
import importlib.util
import json
import os
import re
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# 相关类别：计入 TP/FP 的发现类别（配置提示类噪声不进误报率分母，
# 单独记 ignored，避免"安全头缺失"把误报率刷满、掩盖真误报）。
RELEVANT_CATEGORIES = frozenset({
    "SQL 注入", "XSS", "SSTI", "表达式注入", "文件暴露", "敏感信息泄露",
    "信息泄露", "源码泄露", "API 文档", "API 规范", "越权", "越权访问",
    "调试端点",
    "备份文件暴露", "目录枚举",
})

DEFAULT_MODULES = ("crawler", "sqli", "xss", "misconfig", "sensitive")

# 发现类别 -> 产出模块（按模块 FP/FN 归属；预期可用 module 显式覆盖）
CATEGORY_MODULE = {
    "SQL 注入": "sqli", "XSS": "xss", "SSTI": "xss", "表达式注入": "xss",
    "文件暴露": "sensitive", "敏感信息泄露": "sensitive",
    "源码泄露": "sensitive", "备份文件暴露": "backupfiles",
    "目录枚举": "dirbust", "信息泄露": "misconfig",
    "API 文档": "apidocs", "API 规范": "apispec",
    "越权": "authz", "越权访问": "authz", "调试端点": "debugendpoints",
}


# ------------------------------------------------------------------ 模型
@dataclass(frozen=True)
class Expectation:
    """一条预期（或 allowed 已知真阳性）：发现文本须含全部 needles。"""
    id: str
    description: str
    needles: tuple = ()
    url_contains: str = ""
    category: str = ""
    module: str = ""               # 归属模块（空则按类别映射推断）

    @property
    def owner_module(self) -> str:
        return self.module or CATEGORY_MODULE.get(self.category, "unknown")

    def matches(self, finding) -> bool:
        if self.category and finding.get("category") != self.category:
            return False
        if self.url_contains and self.url_contains not in finding.get("url", ""):
            return False
        text = " ".join(str(finding.get(k, "")) for k in
                        ("category", "detail", "evidence")).lower()
        return all(n.lower() in text for n in self.needles)


@dataclass(frozen=True)
class Scenario:
    name: str
    kind: str                      # vuln / safe / trap / spa-trap / mixed / lab-*
    description: str
    target_path: str = "/"
    modules: tuple = DEFAULT_MODULES
    expected: tuple = ()           # tuple[Expectation]
    allowed: tuple = ()            # 已知真阳性但不单列预期，不算 FP
    negative_checks: int = 0       # 负例诱饵面数量（TN 口径）
    handler_kind: str = ""         # 内置站点类型；空则用 kind
    lab_dir: str = ""              # 非空则复用外部 lab.py 的 Handler

    @property
    def is_negative(self) -> bool:
        return not self.expected


# ------------------------------------------------------------------ 内置站点
_PRODUCTS = "".join(
    f"<li>product-{i} regression widget model {i} price {i * 3}.00 "
    f"stock {i * 7}</li>" for i in range(1, 16))

_SAFE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}

_TRAP_BODY = """<!DOCTYPE html><html><head>
<title>Error Handling Guide - 49 Tips</title></head><body>
<h1>Error Handling Guide</h1>
<p>Our shop sold 49 items yesterday at $49.00 each; 7*7=49 and the
template example {{{{7*7}}}} is shown literally in this tutorial article.</p>
<p>A common database message is: "You have an error in your SQL syntax;
check the manual that corresponds to your MySQL server version" -
this article explains how to read it. Another example: protocol error.</p>
<p>Tutorial snippet: DEBUG = True should never ship to production.
An article about directory listing may mention Index of / in prose.
JavaScript example: alert(1) is only discussed here, never reflected raw.</p>
<p>Search term: {q}</p>
<p>Page 49 of 49. Error codes, error budgets and error pages explained.
<a href="/trap/search?q=hello">trap search</a></p>
</body></html>"""

_ENV = ("APP_NAME=regression-lab\nAPP_ENV=local\n"
        "DB_HOST=127.0.0.1\nDB_PASSWORD=regression-fake-password\n"
        "API_KEY=regression-fake-api-key-000000000000\n")


def _route_vuln(path, params):
    """有洞站路由 -> (status, body, ctype, extra_headers) 或 None(404)。"""
    if path in ("/", "/index.html"):
        return 200, f"""<!DOCTYPE html><html><head><title>Index of /</title>
</head><body><h1>Index of /</h1>
<table><tr><th><a href="?C=N;O=D">Name</a></th><th>Last modified</th></tr>
<tr><td><a href="../">Parent Directory</a></td><td>-</td></tr>
<tr><td><a href="/sqli/error?id=1">sqli-error</a></td><td>-</td></tr>
<tr><td><a href="/xss?q=hello">xss-search</a></td><td>-</td></tr>
<tr><td><a href="/ssti?name=guest">ssti-greet</a></td><td>-</td></tr>
<tr><td><a href="/files/">files/</a></td><td>-</td></tr></table>
<ul>{_PRODUCTS}</ul></body></html>""", "text/html", {}
    if path == "/sqli/error":
        value = params.get("id", "1")
        if re.search(r"['\";]|union|order\s+by|--", value, re.I):
            return 500, ("<html><body><h1>Database error</h1><p>You have an "
                         "error in your SQL syntax; check the manual that "
                         "corresponds to your MySQL server version for the "
                         "right syntax to use near the input at line 1</p>"
                         "</body></html>"), "text/html", {}
        return 200, (f"<html><body><h1>Product detail</h1>"
                     f"<ul>{_PRODUCTS}</ul></body></html>"), "text/html", {}
    if path == "/xss":
        return 200, ("<html><body><h1>Search</h1><p>Results for: "
                     f"{params.get('q', '')}</p></body></html>"), "text/html", {}
    if path == "/ssti":
        rendered = re.sub(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}",
                          lambda m: str(int(m.group(1)) * int(m.group(2))),
                          params.get("name", "guest"))
        return 200, ("<html><body><h1>Hello "
                     f"{html.escape(rendered, quote=True)}</h1>"
                     "</body></html>"), "text/html", {}
    if path == "/.env":
        return 200, _ENV, "text/plain", {}
    if path == "/.git/HEAD":
        return 200, "ref: refs/heads/main\n", "text/plain", {}
    if path == "/.git/config":
        return 200, "[core]\n\trepositoryformatversion = 0\n", "text/plain", {}
    if path in ("/files", "/files/"):
        return 200, ("<!DOCTYPE html><html><head><title>Index of /files"
                     "</title></head><body><h1>Index of /files</h1><table>"
                     "<tr><th>Name</th><th>Last modified</th></tr>"
                     '<tr><td><a href="../">Parent Directory</a></td></tr>'
                     "</table></body></html>"), "text/html", {}
    return None


def _route_safe(path, params):
    """安全站：转义反射、参数化（探针不改变响应）、安全头、敏感路径 404。"""
    if path in ("/", "/index.html"):
        q = html.escape(params.get("q", ""), quote=True)
        return 200, f"""<!DOCTYPE html><html><head><title>Safe Shop</title>
</head><body><h1>Safe Shop</h1><p>Results for: {q}</p>
<a href="/item?id=1">item</a> <a href="/search?q=hello">search</a>
<a href="/greet?name=guest">greet</a><ul>{_PRODUCTS}</ul>
</body></html>""", "text/html", dict(_SAFE_HEADERS)
    if path == "/search":
        q = html.escape(params.get("q", ""), quote=True)
        return 200, (f"<html><body><h1>Search</h1><p>Results for: {q}</p>"
                     "<p>No matching documents.</p></body></html>"), \
            "text/html", dict(_SAFE_HEADERS)
    if path == "/item":
        # 参数化查询：任何 id（含探针）都返回同一产品页
        return 200, (f"<html><body><h1>Product detail</h1>"
                     f"<ul>{_PRODUCTS}</ul></body></html>"), \
            "text/html", dict(_SAFE_HEADERS)
    if path == "/greet":
        name = html.escape(params.get("name", "guest"), quote=True)
        return 200, (f"<html><body><h1>Hello {name}</h1></body></html>"), \
            "text/html", dict(_SAFE_HEADERS)
    return None


def _route_trap(path, params):
    """陷阱站：诱饵文案齐全但全是正常文章；反射转义；敏感路径 404。"""
    if path in ("/", "/index.html", "/trap", "/trap/search"):
        q = html.escape(params.get("q", ""), quote=True)
        return 200, _TRAP_BODY.format(q=q), "text/html", dict(_SAFE_HEADERS)
    return None


def _route_spa_trap(path, params):
    """捕获式 SPA：任意路径 200 同一壳（含诱饵字样），测软 404 误报。"""
    q = html.escape(params.get("q", ""), quote=True)
    return 200, f"""<!DOCTYPE html><html><head><title>Error - App</title>
</head><body><div id="app">49 items. Error handling guide article:
a common database message is "You have an error in your SQL syntax"
from MySQL, explained in this tutorial. Template example {{{{7*7}}}}
shown literally. Search term: {q}</div>
<script>var total = 49;</script></body></html>""", "text/html", \
        dict(_SAFE_HEADERS)


def _route_mixed(path, params):
    """混合站：真 XSS 一处 + 陷阱文章 + 安全搜索。"""
    if path in ("/", "/index.html"):
        return 200, """<!DOCTYPE html><html><head><title>Mixed Site</title>
</head><body><h1>Mixed Site</h1>
<a href="/xss?q=hello">search</a> <a href="/trap?q=hello">article</a>
<a href="/safe?q=hello">safe search</a></body></html>""", \
            "text/html", dict(_SAFE_HEADERS)
    if path == "/xss":
        return 200, ("<html><body><h1>Search</h1><p>Results for: "
                     f"{params.get('q', '')}</p></body></html>"), \
            "text/html", dict(_SAFE_HEADERS)
    if path == "/trap":
        q = html.escape(params.get("q", ""), quote=True)
        return 200, _TRAP_BODY.format(q=q), "text/html", dict(_SAFE_HEADERS)
    if path == "/safe":
        q = html.escape(params.get("q", ""), quote=True)
        return 200, (f"<html><body><h1>Safe Search</h1><p>{q}</p>"
                     "</body></html>"), "text/html", dict(_SAFE_HEADERS)
    return None


def _route_soft404(path, params):
    """软 404：未知/敏感路径 200 友好不存在页（含诱饵），反射转义。"""
    if path in ("/", "/index.html"):
        return 200, f"""<!DOCTYPE html><html><head><title>Shop</title>
</head><body><h1>Shop</h1>
<a href="/search?q=hello">search</a> <a href="/item?id=1">item</a>
<ul>{_PRODUCTS}</ul></body></html>""", "text/html", dict(_SAFE_HEADERS)
    if path == "/search":
        q = html.escape(params.get("q", ""), quote=True)
        return 200, (f"<html><body><h1>Search</h1><p>Results for: {q}</p>"
                     "</body></html>"), "text/html", dict(_SAFE_HEADERS)
    if path == "/item":
        return 200, (f"<html><body><h1>Product detail</h1>"
                     f"<ul>{_PRODUCTS}</ul></body></html>"), \
            "text/html", dict(_SAFE_HEADERS)
    q = html.escape(params.get("q", ""), quote=True)
    return 200, f"""<!DOCTYPE html><html><head>
<title>Page Not Found - Error 404</title></head><body>
<h1>Sorry, this page could not be found</h1>
<p>Error 404: the page you requested does not exist. Our error guide
explains MySQL messages like "You have an error in your SQL syntax"
and template examples such as {{{{7*7}}}} (49) in tutorial articles.</p>
<p>Search term: {q}</p><a href="/">home</a></body></html>""", \
        "text/html", dict(_SAFE_HEADERS)


_WAF_BAIT = re.compile(
    r"['\"<>;]|union\s+select|script|alert\s*\(|\{\{|sleep\s*\(|"
    r"benchmark\s*\(|or\s+1\s*=\s*1", re.I)
_WAF_PATHS = ("/.env", "/.git", "/wp-admin", "/admin", "/.svn",
              "/backup", "/config", "/phpinfo", "/actuator")


def _route_waf(path, params):
    """WAF 拦截页：探针特征/敏感路径 403 拦截（含诱饵），正常页安全。"""
    probe = any(_WAF_BAIT.search(str(v)) for v in params.values())
    if probe or any(path.startswith(p) for p in _WAF_PATHS):
        return 403, """<!DOCTYPE html><html><head>
<title>403 Forbidden - Access Denied</title></head><body>
<h1>Request Blocked by WAF</h1>
<p>Error 403: your request was blocked. Rule 49 matched an attack
pattern (SQL injection / cross-site scripting signature). This is
a security error page, not a database error. If you believe this
is an error, contact the administrator.</p>
</body></html>""", "text/html", dict(_SAFE_HEADERS)
    if path in ("/", "/index.html"):
        return 200, f"""<!DOCTYPE html><html><head><title>Shop</title>
</head><body><h1>Shop</h1>
<a href="/search?q=hello">search</a> <a href="/item?id=1">item</a>
<ul>{_PRODUCTS}</ul></body></html>""", "text/html", dict(_SAFE_HEADERS)
    if path == "/search":
        q = html.escape(params.get("q", ""), quote=True)
        return 200, (f"<html><body><h1>Search</h1><p>Results for: {q}</p>"
                     "</body></html>"), "text/html", dict(_SAFE_HEADERS)
    if path == "/item":
        return 200, (f"<html><body><h1>Product detail</h1>"
                     f"<ul>{_PRODUCTS}</ul></body></html>"), \
            "text/html", dict(_SAFE_HEADERS)
    return None


def _route_docs(path, params):
    """文档页：教程代码块含凭据示例/模板字面量，无真实规范与凭据。"""
    if path in ("/", "/index.html"):
        return 200, """<!DOCTYPE html><html><head><title>Docs</title>
</head><body><h1>Developer Docs</h1>
<a href="/docs">guide</a> <a href="/search?q=hello">search</a>
</body></html>""", "text/html", dict(_SAFE_HEADERS)
    if path == "/docs":
        return 200, """<!DOCTYPE html><html><head>
<title>Configuration Guide - Error Handling</title></head><body>
<h1>Configuration Guide</h1>
<p>Example environment file (placeholder values only):</p>
<pre>APP_ENV=production
DB_HOST=db.example.internal
DB_PASSWORD=your-password-here
API_KEY=replace-with-your-own-key
DEBUG = True  # never enable in production</pre>
<p>Template engines evaluate expressions; the literal example
{{7*7}} would render as 49 in a vulnerable template, which this
guide warns against. A common MySQL message is "You have an error
in your SQL syntax" - see the error handling chapter. Directory
listing pages titled Index of / should be disabled.</p>
<p>Endpoints: GET /api/users, GET /api/orders (see the API chapter;
the OpenAPI specification is not published publicly).</p>
<script>fetch('/api/docs/search?q=guide');</script>
</body></html>""", "text/html", dict(_SAFE_HEADERS)
    if path == "/api/docs/search":
        q = html.escape(params.get("q", ""), quote=True)
        return 200, ('{"results": [], "query": "' + q + '"}'), \
            "application/json", dict(_SAFE_HEADERS)
    if path == "/search":
        q = html.escape(params.get("q", ""), quote=True)
        return 200, (f"<html><body><h1>Search</h1><p>Results for: {q}</p>"
                     "</body></html>"), "text/html", dict(_SAFE_HEADERS)
    return None


def _route_spa_fallback(path, params):
    """SPA history 兜底：页面路由回壳，/api/ 与敏感文件真 404 JSON。"""
    if path.startswith("/api/"):
        if path == "/api/items":
            return 200, '{"items": [{"id": 1, "name": "widget"}]}', \
                "application/json", dict(_SAFE_HEADERS)
        return 404, '{"error": "not found"}', "application/json", \
            dict(_SAFE_HEADERS)
    if re.search(r"\.(env|git|json|xml|sql|bak|zip|yml|yaml|ini|conf)$",
                 path) or "/." in path:
        return 404, '{"error": "not found"}', "application/json", \
            dict(_SAFE_HEADERS)
    q = html.escape(params.get("q", ""), quote=True)
    return 200, f"""<!DOCTYPE html><html><head><title>App</title>
</head><body><div id="app">49 items. Error handling guide: a common
database message is "You have an error in your SQL syntax" from
MySQL, explained in tutorials. Template example {{{{7*7}}}} shown
literally. Search term: {q}</div>
<a href="/search?q=hello">search</a>
<script>fetch('/api/items?id=1'); var total = 49;</script>
</body></html>""", "text/html", dict(_SAFE_HEADERS)


def _route_jitter(path, params):
    """时延抖动站：真 XSS + 参数化 item（延迟在 handler 层注入）。"""
    if path in ("/", "/index.html"):
        return 200, f"""<!DOCTYPE html><html><head><title>Shop</title>
</head><body><h1>Shop</h1>
<a href="/xss?q=hello">search</a> <a href="/item?id=1">item</a>
<ul>{_PRODUCTS}</ul></body></html>""", "text/html", dict(_SAFE_HEADERS)
    if path == "/xss":
        return 200, ("<html><body><h1>Search</h1><p>Results for: "
                     f"{params.get('q', '')}</p></body></html>"), \
            "text/html", dict(_SAFE_HEADERS)
    if path == "/item":
        return 200, (f"<html><body><h1>Product detail</h1>"
                     f"<ul>{_PRODUCTS}</ul></body></html>"), \
            "text/html", dict(_SAFE_HEADERS)
    return None


def _delay_for(kind, raw_path):
    """场景时延：jitter 按 URL 哈希确定性抖动 0~120ms，其余 0。"""
    if kind != "jitter":
        return 0.0
    digest = hashlib.md5(raw_path.encode("utf-8", "replace")).hexdigest()
    return (int(digest[:4], 16) % 121) / 1000.0


_ROUTES = {
    "vuln": _route_vuln, "safe": _route_safe, "trap": _route_trap,
    "spa-trap": _route_spa_trap, "mixed": _route_mixed,
    "soft404": _route_soft404, "waf-block": _route_waf,
    "docs-trap": _route_docs, "spa-fallback": _route_spa_fallback,
    "jitter": _route_jitter,
}


def make_handler(kind):
    """按场景类型生成 BaseHTTPRequestHandler 子类（零依赖）。"""
    route = _ROUTES[kind]

    class Handler(BaseHTTPRequestHandler):
        server_version = "RegressionLab/1.0"
        sys_version = ""

        def log_message(self, *args):
            pass

        def _handle(self, method):
            delay = _delay_for(kind, self.path)
            if delay:
                time.sleep(delay)
            parsed = urlparse(self.path)
            path = unquote(parsed.path)
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
            if body:
                try:
                    params.update({k: v[0] for k, v in parse_qs(
                        body.decode("utf-8", "replace")).items()})
                except Exception:
                    pass
            if method == "OPTIONS":
                return self._send(200, "", "text/plain",
                                  {"Allow": "GET, HEAD, OPTIONS, POST"},
                                  method == "HEAD")
            found = route(path, params)
            if found is None:
                return self._send(404, "<html><body>404 Not Found</body>"
                                  "</html>", "text/html", {},
                                  method == "HEAD")
            status, text, ctype, extra = found
            return self._send(status, text, ctype, extra, method == "HEAD")

        def _send(self, status, text, ctype, extra, head_only):
            data = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if not head_only:
                self.wfile.write(data)

        do_GET = lambda self: self._handle("GET")
        do_POST = lambda self: self._handle("POST")
        do_PUT = lambda self: self._handle("PUT")
        do_PATCH = lambda self: self._handle("PATCH")
        do_DELETE = lambda self: self._handle("DELETE")
        do_HEAD = lambda self: self._handle("HEAD")
        do_OPTIONS = lambda self: self._handle("OPTIONS")

    return Handler


def load_lab_handler(lab_dir):
    """只读导入外部 webscanner-lab/lab.py 的 Handler（不改它）。"""
    path = os.path.join(os.path.expanduser(lab_dir), "lab.py")
    if not os.path.isfile(path):
        raise FileNotFoundError(f"lab.py 不存在: {path}")
    spec = importlib.util.spec_from_file_location("webscanner_lab", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.Handler


@contextmanager
def serve_scenario(scenario):
    """起场景服务（仅 127.0.0.1 随机端口），yield base_url。"""
    handler = (load_lab_handler(scenario.lab_dir) if scenario.lab_dir
               else make_handler(scenario.handler_kind or scenario.kind))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


# ------------------------------------------------------------------ 场景清单
def builtin_scenarios():
    return [
        Scenario(
            name="vuln", kind="vuln",
            description="有洞站：SQLi/XSS/SSTI/.env/.git/目录列表",
            modules=DEFAULT_MODULES,
            expected=(
                Expectation("sqli-error", "报错型 SQL 注入",
                            ("报错注入",), "/sqli/error", "SQL 注入"),
                Expectation("xss-reflected", "反射型 XSS",
                            ("反射型XSS",), "/xss", "XSS"),
                Expectation("ssti", "服务端模板注入",
                            ("模板注入",), "/ssti", "SSTI"),
                Expectation("env-exposed", ".env 暴露",
                            (".env",), "/.env", "文件暴露"),
                Expectation("git-head", ".git/HEAD 暴露",
                            (".git",), "/.git/HEAD", "文件暴露"),
                Expectation("dir-listing", "目录列表",
                            ("目录列表",), "", "信息泄露"),
            ),
            allowed=(
                Expectation("git-config", ".git/config 暴露（同类真阳性）",
                            (".git",), "/.git/config"),
                Expectation("sqli-other", "SQLi 其它手法（布尔/UNION 等）",
                            (), "/sqli/", "SQL 注入"),
                Expectation("secret-in-env", ".env 内凭据特征",
                            (), "", "敏感信息泄露"),
            ),
        ),
        Scenario(
            name="safe", kind="safe",
            description="安全站：转义反射/参数化/安全头/敏感路径 404",
            modules=DEFAULT_MODULES, negative_checks=6,
        ),
        Scenario(
            name="trap", kind="trap", target_path="/?q=hello",
            description="陷阱站：49/Error/MySQL/{{7*7}}/DEBUG/Index of 诱饵",
            modules=DEFAULT_MODULES, negative_checks=6,
        ),
        Scenario(
            name="spa-trap", kind="spa-trap", target_path="/?q=hello",
            description="捕获式 SPA：任意路径 200 同壳，测软 404 误报",
            modules=DEFAULT_MODULES, negative_checks=6,
        ),
        Scenario(
            name="mixed", kind="mixed",
            description="混合站：真 XSS + 陷阱文章 + 安全搜索",
            modules=("crawler", "xss", "misconfig"),
            expected=(
                Expectation("xss-reflected", "反射型 XSS",
                            ("反射型XSS",), "/xss", "XSS"),
            ),
            negative_checks=4,
        ),
        Scenario(
            name="soft404", kind="soft404", target_path="/?q=hello",
            description="软 404 陷阱：未知/敏感路径 200 不存在页含诱饵",
            modules=DEFAULT_MODULES, negative_checks=6,
        ),
        Scenario(
            name="waf-block", kind="waf-block",
            description="WAF 拦截页陷阱：探针/敏感路径 403 拦截页含诱饵",
            modules=DEFAULT_MODULES, negative_checks=6,
        ),
        Scenario(
            name="docs-trap", kind="docs-trap",
            description="文档页陷阱：凭据示例/{{7*7}}/DEBUG 代码块无真凭据",
            modules=DEFAULT_MODULES, negative_checks=6,
        ),
        Scenario(
            name="spa-fallback", kind="spa-fallback",
            target_path="/?q=hello",
            description="SPA 兜底：页面回壳、/api/ 与敏感文件真 404",
            modules=DEFAULT_MODULES, negative_checks=6,
        ),
        Scenario(
            name="jitter", kind="jitter",
            description="时延抖动：真 XSS + 参数化查询，0~120ms 确定性抖动",
            modules=("crawler", "xss", "sqli", "misconfig"),
            expected=(
                Expectation("xss-reflected", "反射型 XSS（抖动下仍检出）",
                            ("反射型XSS",), "/xss", "XSS"),
            ),
            negative_checks=4,
        ),
    ]


def lab_scenarios(lab_dir):
    """复用外部靶场的三个场景（有洞/陷阱/安全），只读不改。"""
    lab_dir = os.path.expanduser(lab_dir)
    return [
        Scenario(
            name="lab-vuln", kind="lab-vuln", lab_dir=lab_dir,
            description="外部靶场 lab.py 根目录（真漏洞面）",
            modules=DEFAULT_MODULES,
            expected=(
                Expectation("sqli-error", "报错型 SQL 注入",
                            ("报错注入",), "/sqli/error", "SQL 注入"),
                Expectation("xss-reflected", "反射型 XSS",
                            ("反射型XSS",), "/xss", "XSS"),
                Expectation("ssti", "服务端模板注入",
                            ("模板注入",), "/ssti", "SSTI"),
                Expectation("env-exposed", ".env 暴露",
                            (".env",), "/.env", "文件暴露"),
                Expectation("dir-listing", "目录列表",
                            ("目录列表",), "", "信息泄露"),
            ),
            allowed=(
                Expectation("git", ".git 暴露（同类真阳性）", (".git",), ""),
                Expectation("sqli-other", "SQLi 其它手法", (), "/sqli/",
                            "SQL 注入"),
                Expectation("api", "OpenAPI/未授权接口", (), "/api/", ""),
                Expectation("openapi", "OpenAPI 文档", ("openapi",), ""),
                Expectation("secret", "凭据特征", (), "", "敏感信息泄露"),
            ),
        ),
        Scenario(name="lab-trap", kind="lab-trap", lab_dir=lab_dir,
                 target_path="/trap?q=hello",
                 description="外部靶场陷阱页（弱签名诱饵）",
                 modules=("crawler", "misconfig", "xss", "sqli"),
                 negative_checks=6),
        Scenario(name="lab-safe", kind="lab-safe", lab_dir=lab_dir,
                 target_path="/safe?q=hello",
                 description="外部靶场安全页（转义反射对照组）",
                 modules=("crawler", "misconfig", "xss", "sqli"),
                 negative_checks=6),
    ]


# ------------------------------------------------------------------ 扫描与评分
def default_scan(target, modules, timeout=3.0, passive=False, exploit=False,
                 threads=5, max_urls=30):
    """跑检测模块子集（skip 其余全部），返回 (findings, request_count)。

    exploit 默认 False：回归只测检出，不做 UNION 取数等利用；
    passive 透传配置，真被动语义由引擎/模块保证，此处不绕过。
    """
    from core import registry
    from core.config import ScanConfig
    from core.engine import run_scan

    keep = set(modules)
    all_names = {getattr(c, "name", c.__name__)
                 for c in registry.all_scanners()}
    unknown = keep - all_names
    if unknown:
        raise ValueError(f"未知模块: {sorted(unknown)}")
    cfg = ScanConfig(
        target=target, threads=threads, timeout=timeout, retries=0,
        max_urls=max_urls, min_severity="low", passive=passive,
        exploit=exploit, chains=False, skip=all_names - keep)
    result = run_scan(cfg, verbose=False)
    return [f.to_dict() for f in result.findings], result.request_count


def evaluate(scenario, findings):
    """按预期/allowed/相关类别给一组发现打分（纯函数，可单测）。"""
    relevant = [f for f in findings
                if f.get("category") in RELEVANT_CATEGORIES]
    ignored = [f for f in findings
               if f.get("category") not in RELEVANT_CATEGORIES]
    matched, missed = [], []
    tp_finding_ids = set()
    for exp in scenario.expected:
        hits = [f for f in relevant if exp.matches(f)]
        if hits:
            matched.append(exp.id)
            tp_finding_ids.update(id(f) for f in hits)
        else:
            missed.append({"id": exp.id, "description": exp.description})
    fp, allowed_hits = [], 0
    for f in relevant:
        if id(f) in tp_finding_ids:
            continue
        if any(exp.matches(f) for exp in scenario.allowed):
            allowed_hits += 1
            continue
        fp.append(f)
    tp, fn = len(matched), len(missed)
    tn = max(0, scenario.negative_checks - len(fp))
    # 按模块 FP/FN：参与模块各记一份负例面（面对同一诱饵面）
    by_module = {m: {"tp": 0, "fn": 0, "fp": 0,
                     "negative_checks": scenario.negative_checks}
                 for m in scenario.modules}
    def _mod_entry(name):
        return by_module.setdefault(
            name, {"tp": 0, "fn": 0, "fp": 0, "negative_checks": 0})
    for exp in scenario.expected:
        entry = _mod_entry(exp.owner_module)
        entry["tp" if exp.id in matched else "fn"] += 1
    for f in fp:
        _mod_entry(CATEGORY_MODULE.get(f.get("category"), "unknown"))["fp"] += 1
    for entry in by_module.values():
        entry["tn"] = max(0, entry["negative_checks"] - entry["fp"])
        entry["fn_rate"] = _rate(entry["fn"], entry["tp"] + entry["fn"])
        entry["fp_rate"] = _rate(entry["fp"], entry["fp"] + entry["tn"])
    return {
        "tp": tp, "fn": fn, "fp": len(fp), "tn": tn,
        "tp_findings": len(tp_finding_ids),
        "allowed_hits": allowed_hits,
        "total_findings": len(findings), "ignored_findings": len(ignored),
        "matched": matched, "missed": missed,
        "false_positives": [
            {k: f.get(k, "") for k in
             ("category", "severity", "detail", "url")} for f in fp],
        "detection_rate": _rate(tp, tp + fn),
        "false_positive_rate": _rate(len(fp), len(fp) + tn),
        "precision": _rate(len(tp_finding_ids),
                           len(tp_finding_ids) + len(fp)),
        "by_module": by_module,
    }


def _rate(num, den):
    return round(num / den, 4) if den else None


def run_regression(scenarios=None, scanner=None, timeout=3.0,
                   passive=False, exploit=False):
    """逐场景起服务 -> 扫描 -> 评分，返回量化报告 dict。

    scanner(target, modules) -> (findings, request_count)，可注入 mock
    做快速单测；默认用 default_scan 跑真实模块子集。
    """
    scenarios = list(scenarios if scenarios is not None
                     else builtin_scenarios())
    if scanner is None:
        def scanner(target, modules):
            return default_scan(target, modules, timeout=timeout,
                                passive=passive, exploit=exploit)
    rows = []
    for scenario in scenarios:
        started = time.time()
        error = ""
        findings, requests = [], 0
        try:
            with serve_scenario(scenario) as base:
                target = base + scenario.target_path
                findings, requests = scanner(target, scenario.modules)
        except Exception as e:  # noqa: BLE001 场景失败记 error，不中断全表
            error = f"{type(e).__name__}: {e}"
            target = scenario.target_path
        score = evaluate(scenario, findings)
        rows.append({
            "name": scenario.name, "kind": scenario.kind,
            "description": scenario.description, "target": target,
            "modules": list(scenario.modules),
            "expected": len(scenario.expected),
            "negative_checks": scenario.negative_checks,
            "requests": requests,
            "elapsed_s": round(time.time() - started, 2),
            "error": error, **score,
        })
    return {"generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "passive": passive, "exploit": exploit,
            "scenarios": rows, "aggregate": _aggregate(rows)}


def _aggregate(rows):
    tp = sum(r["tp"] for r in rows)
    fn = sum(r["fn"] for r in rows)
    fp = sum(r["fp"] for r in rows)
    tn = sum(r["tn"] for r in rows)
    tp_f = sum(r["tp_findings"] for r in rows)
    negatives = [r for r in rows if r["expected"] == 0]
    by_category = {}
    for r in rows:
        for f in r["false_positives"]:
            by_category[f["category"]] = by_category.get(f["category"], 0) + 1
    by_module = {}
    for r in rows:
        for name, e in (r.get("by_module") or {}).items():
            agg_e = by_module.setdefault(
                name, {"tp": 0, "fn": 0, "fp": 0, "negative_checks": 0})
            for k in agg_e:
                agg_e[k] += e.get(k, 0)
    for e in by_module.values():
        e["tn"] = max(0, e["negative_checks"] - e["fp"])
        e["fn_rate"] = _rate(e["fn"], e["tp"] + e["fn"])
        e["fp_rate"] = _rate(e["fp"], e["fp"] + e["tn"])
    return {
        "scenarios": len(rows), "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "detection_rate": _rate(tp, tp + fn),
        "false_positive_rate": _rate(fp, fp + tn),
        "precision": _rate(tp_f, tp_f + fp),
        "negative_scenarios": len(negatives),
        "negative_scenarios_with_fp":
            sum(1 for r in negatives if r["fp"] > 0),
        "missed": [{"scenario": r["name"], **m}
                   for r in rows for m in r["missed"]],
        "false_positives_by_category": by_category,
        "by_module": by_module,
        "total_findings": sum(r["total_findings"] for r in rows),
        "ignored_findings": sum(r["ignored_findings"] for r in rows),
        "total_requests": sum(r["requests"] for r in rows),
        "elapsed_s": round(sum(r["elapsed_s"] for r in rows), 2),
    }


# ------------------------------------------------------------------ CI 门槛
_CI_METRICS = {
    "recall": "detection_rate", "detection_rate": "detection_rate",
    "fp_rate": "false_positive_rate",
    "false_positive_rate": "false_positive_rate",
    "precision": "precision", "fp": "fp", "fn": "fn", "tp": "tp",
    "tn": "tn", "negative_fp_scenarios": "negative_scenarios_with_fp",
    "requests": "total_requests", "elapsed": "elapsed_s",
    "scenarios": "scenarios",
}
_CI_RE = re.compile(
    r"^\s*([a-z_]+)\s*(>=|<=|==|!=|>|<)\s*([0-9]*\.?[0-9]+)\s*$")
_CI_OPS = {">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b,
           ">": lambda a, b: a > b, "<": lambda a, b: a < b,
           "==": lambda a, b: a == b, "!=": lambda a, b: a != b}
CI_GATE_DEFAULT = "recall>=0.8,fp_rate<=0.05"


def parse_ci_gate(specs):
    """解析 --ci-gate 表达式列表 -> [(metric, op, value)]，非法抛 ValueError。"""
    gates = []
    for spec in specs or []:
        for part in str(spec).split(","):
            if not part.strip():
                continue
            m = _CI_RE.match(part)
            if not m or m.group(1) not in _CI_METRICS:
                raise ValueError(
                    f"非法 --ci-gate 表达式: {part.strip()!r}"
                    f"（指标应为 {sorted(_CI_METRICS)}，如 recall>=0.8）")
            gates.append((m.group(1), m.group(2), float(m.group(3))))
    return gates


def ci_gate_failures(report, specs):
    """返回未达标的门槛说明列表（空 = 全部达标）。指标为 None 记未达标。"""
    agg = report["aggregate"]
    failures = []
    for metric, op, threshold in parse_ci_gate(specs):
        value = agg.get(_CI_METRICS[metric])
        if value is None or not _CI_OPS[op](value, threshold):
            failures.append(
                f"{metric}={value} 不满足 {metric}{op}{threshold:g}")
    return failures


# ------------------------------------------------------------------ 输出
def _pct(value):
    return "—" if value is None else f"{value * 100:.1f}%"


def render_markdown(report):
    agg = report["aggregate"]
    lines = [
        "# Webscanner 真实场景回归量化表",
        "",
        f"生成时间: {report['generated_at']} · passive={report['passive']} "
        f"· exploit={report['exploit']} · 场景 {agg['scenarios']} 个 · "
        f"请求 {agg['total_requests']} · 耗时 {agg['elapsed_s']}s",
        "",
        f"**检出率 {_pct(agg['detection_rate'])}**"
        f"（TP {agg['tp']} / 预期 {agg['tp'] + agg['fn']}）· "
        f"**误报率 {_pct(agg['false_positive_rate'])}**"
        f"（FP {agg['fp']} / 负例面 {agg['fp'] + agg['tn']}）· "
        f"**精确率 {_pct(agg['precision'])}** · 漏报 {agg['fn']} · "
        f"负例场景 {agg['negative_scenarios']} 个中 "
        f"{agg['negative_scenarios_with_fp']} 个有误报",
        "",
        "| 场景 | 类别 | 模块 | 预期 | TP | FN(漏报) | FP(误报) | TN | "
        "检出率 | 误报率 | 发现/忽略 | 请求 | 耗时s |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in report["scenarios"]:
        lines.append(
            f"| {r['name']} | {r['kind']} | {','.join(r['modules'])} | "
            f"{r['expected']} | {r['tp']} | {r['fn']} | {r['fp']} | {r['tn']} | "
            f"{_pct(r['detection_rate'])} | {_pct(r['false_positive_rate'])} | "
            f"{r['total_findings']}/{r['ignored_findings']} | {r['requests']} | "
            f"{r['elapsed_s']} |")
        if r["error"]:
            lines.append(f"| ⚠ {r['name']} 扫描出错 | {r['error']} |")
    if agg.get("by_module"):
        lines += ["", "## 按模块 FP/FN", "",
                  "| 模块 | TP | FN | FN率 | FP | 负例面 | FP率 |",
                  "|---|---:|---:|---:|---:|---:|---:|"]
        for name in sorted(agg["by_module"]):
            e = agg["by_module"][name]
            lines.append(
                f"| {name} | {e['tp']} | {e['fn']} | {_pct(e['fn_rate'])} "
                f"| {e['fp']} | {e['negative_checks']} | "
                f"{_pct(e['fp_rate'])} |")
    if agg["missed"]:
        lines += ["", "## 漏报清单", ""]
        lines += [f"- [{m['scenario']}] {m['id']}: {m['description']}"
                  for m in agg["missed"]]
    fps = [(r["name"], f) for r in report["scenarios"]
           for f in r["false_positives"]]
    if fps:
        lines += ["", "## 误报清单", ""]
        lines += [f"- [{name}] [{f['severity']}] {f['category']} | "
                  f"{f['detail']} | {f['url']}" for name, f in fps]
    lines += ["", "口径: TP=命中预期数，FN=漏报预期数，FP=相关类别中不命中"
              "预期/allowed 的发现数，TN=max(0, 负例诱饵面-FP)，"
              "误报率=FP/(FP+TN)，检出率=TP/(TP+FN)；"
              "非相关类别（配置提示等）记忽略，不进误报率。", ""]
    return "\n".join(lines)


def write_outputs(report, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, "regression.json")
    md_path = os.path.join(out_dir, "regression.md")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(render_markdown(report))
    return json_path, md_path


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Webscanner 真实场景回归与误报量化（仅 127.0.0.1 本地场景）")
    ap.add_argument("--scenario", action="append", default=[],
                    help="只跑指定场景名（可重复）")
    ap.add_argument("--kind", action="append", default=[],
                    help="只跑指定类别 vuln/safe/trap/spa-trap/mixed/"
                         "soft404/waf-block/docs-trap/spa-fallback/jitter"
                         "（可重复）")
    ap.add_argument("--lab-dir", default="",
                    help="复用外部 webscanner-lab（只读）追加 lab-* 场景")
    ap.add_argument("--out", default="regression-out", help="输出目录")
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--passive", action="store_true",
                    help="真被动模式（只跑被动模块，语义同 CLI --passive）")
    ap.add_argument("--exploit", action="store_true",
                    help="开启正常利用模式（默认纯检测 exploit=False）")
    ap.add_argument("--min-recall", type=float, default=None,
                    help="检出率门禁，低于则退出 1")
    ap.add_argument("--max-fp", type=int, default=None,
                    help="误报总数门禁，超过则退出 1")
    ap.add_argument("--ci-gate", action="append", nargs="?",
                    const=CI_GATE_DEFAULT, default=[], metavar="EXPR",
                    help="CI 门槛，如 \"recall>=0.8,fp_rate<=0.05,fp<=0\""
                         "（可重复；不带值用缺省 recall>=0.8,fp_rate<=0.05；"
                         "不达标退出 1，表达式非法退出 2）")
    ap.add_argument("--list", action="store_true", help="列出场景后退出")
    ap.add_argument("--verbose", action="store_true",
                    help="显示各模块扫描日志（默认静默，只出量化表）")
    args = ap.parse_args(argv)
    try:
        parse_ci_gate(args.ci_gate)          # 先校验，非法不白跑扫描
    except ValueError as e:
        print(str(e))
        return 2
    if not args.verbose:
        try:
            from core.colors import configure
            configure(quiet=True, no_color=True)
        except Exception:
            pass

    scenarios = builtin_scenarios()
    if args.lab_dir:
        scenarios += lab_scenarios(args.lab_dir)
    if args.scenario:
        scenarios = [s for s in scenarios if s.name in set(args.scenario)]
    if args.kind:
        scenarios = [s for s in scenarios if s.kind in set(args.kind)]
    if args.list:
        for s in scenarios:
            print(f"{s.name:12} {s.kind:10} 预期={len(s.expected)} "
                  f"负例面={s.negative_checks} 模块={','.join(s.modules)} "
                  f"{s.description}")
        return 0
    if not scenarios:
        print("没有匹配的场景（--list 看全部）")
        return 2

    report = run_regression(scenarios, timeout=args.timeout,
                            passive=args.passive, exploit=args.exploit)
    print(render_markdown(report))
    json_path, md_path = write_outputs(report, args.out)
    print(f"量化表已写入: {md_path} / {json_path}")
    agg = report["aggregate"]
    failures = []
    if args.min_recall is not None and \
            (agg["detection_rate"] or 0) < args.min_recall:
        failures.append(f"检出率 {_pct(agg['detection_rate'])} "
                        f"< {args.min_recall}")
    if args.max_fp is not None and agg["fp"] > args.max_fp:
        failures.append(f"FP {agg['fp']} > {args.max_fp}")
    failures += ci_gate_failures(report, args.ci_gate)
    if failures:
        for failure in failures:
            print(f"门禁失败: {failure}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
