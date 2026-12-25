"""
安全配置错误检测模块（被动）
Author: 火柴 | GitHub: huocai250

检测常见的配置类问题：
  - 目录列表（Index of /）
  - 调试模式开启（Django/Flask/Werkzeug/Laravel/Symfony 调试页、堆栈跟踪）
  - 详细错误信息泄露（异常堆栈、框架报错、路径泄露）

v12.1：点击劫持判定移交 headers 模块（缺 XFO）与 csp 模块（缺 frame-ancestors），
       此处不再重复上报同一问题。
"""
import re
from core.scanner import BaseScanner
from core.colors import log

# 只留调试/堆栈专有签名：此前 "<title>.*Error.*</title>" 让任何
# 标题带 Error 的正常页面都报，"DEBUG = True" 在教程文章里也报，
# "Symfony\\Component" 在文档里也报。
DEBUG_SIGNS = [
    (r"Werkzeug Debugger", "Werkzeug/Flask 调试器"),
    (r"Traceback \(most recent call last\)", "Python 堆栈跟踪"),
    (r"Whoops\\?, looks like something went wrong", "Laravel 调试页"),
    (r"Symfony\\Component\\[A-Za-z\\]+(Exception|Error)\b",
     "Symfony 异常"),
    (r"java\.lang\.[A-Za-z]+Exception\s*(?::|\n|\s+at\s)",
     "Java 异常堆栈"),
    # 只认异常堆栈，避免把静态资源路径 /js/org.springframework.js 当成报错页
    (r"org\.springframework\.[A-Za-z.]*(Exception|Error)\b", "Spring 异常堆栈"),
    (r"(?:Warning|Fatal error|Parse error|Notice): .* in \S+ on line \d+",
     "PHP 错误/路径泄露"),
    (r"ORA-\d{5}:", "Oracle 数据库错误"),
    (r"You have an error in your SQL syntax", "MySQL 语法错误"),
    (r"Microsoft OLE DB Provider for (SQL Server|ODBC)", "MSSQL 错误"),
    (r"Django Version:.*Exception Type:", "Django 调试页"),
    (r"rails.*ActionController::RoutingError|"
     r"Action Controller: Exception caught", "Rails 异常页"),
]

# 弱签名：数据库报错文案常被教程/文章引用（「A common database
# message is: "You have an error in your SQL syntax..." - this
# article explains...」），单看文案命中就报必然误报。弱签名还须
# 有错误上下文佐证（见 _weak_sign_context）；堆栈/调试器等强
# 签名不走这条。
WEAK_DESCS = frozenset({"MySQL 语法错误", "MSSQL 错误",
                        "Oracle 数据库错误"})

# 签名近邻出现这些词，说明它多半是被引用讲解的示例文案
_ARTICLE_MARKERS = (
    "article", "tutorial", "explains", "how to read", "example",
    "common database message", "教程", "文章", "示例", "例如",
    "说明页", "处理指南", "error handling guide",
)

# 真报错页的强尾巴：MySQL 完整报错带 near ... at line N
_STRONG_ERROR_TAIL = re.compile(
    r"for the right syntax to use near .{0,120}? at line \d+"
    r"|SQLSTATE\[|Database error|Internal Server Error",
    re.I | re.S)

DIR_LISTING = re.compile(r"<title>\s*Index of /|<h1>\s*Index of /", re.I)
# 目录列表还须有列表结构特征（父目录链接/表头），避免正文提到
# "Index of /" 的文章页被报成开启目录列表
DIR_LISTING_STRUCTURE = re.compile(
    r"Parent Directory|Last modified|\[To Parent Directory\]|"
    r"<a href=\"\?C=[A-Z];O=[AD]\"", re.I)


class MisconfigScanner(BaseScanner):
    name = "misconfig"
    passive = True

    def run(self):
        log("INFO", "安全配置错误检测（点击劫持/目录列表/调试/错误信息）...")
        r = self.baseline(self.target)
        if r is None:   # 500 基线正是错误泄露页，不能用 Response 真值判
            return

        self._error_disclosure(r)
        self._dir_listing(r)

    @staticmethod
    def _weak_sign_context(r, body, match):
        """弱签名（数据库报错文案）是否有错误上下文佐证。

        判定顺序：
          1. 状态 >= 400：响应本身是错误页，文案可信（文章页是 200）；
          2. 签名近邻有文章/教程/示例措辞：被引用的文案，不报；
          3. 带真报错强尾巴（near ... at line N / SQLSTATE /
             Database error 标题）：报；
          4. 其余 200 页面只有孤零零一句报错文案：不报。
        """
        if getattr(r, "status_code", 200) >= 400:
            return True
        window = body[max(0, match.start() - 300):match.end() + 300]
        low = window.lower()
        if any(marker in low for marker in _ARTICLE_MARKERS):
            return False
        if _STRONG_ERROR_TAIL.search(body):
            return True
        # 短错误页：正文不长且带错误标题，孤句也算泄露
        if len(body) < 1500 and re.search(
                r"<title>[^<]*(error|exception|500)[^<]*</title>"
                r"|<h1>[^<]*(error|exception)[^<]*</h1>", body, re.I):
            return True
        return False

    def _error_disclosure(self, r):
        body = r.text or ""
        for pattern, desc in DEBUG_SIGNS:
            match = re.search(pattern, body, re.I)
            if not match:
                continue
            if desc in WEAK_DESCS and \
                    not self._weak_sign_context(r, body, match):
                continue    # 弱签名无上下文：多半是文章引用，试下一签名
            sev = "HIGH" if ("调试" in desc or "Debugger" in desc) else "MEDIUM"
            self.add("信息泄露", sev,
                     f"页面泄露{desc}，可能暴露源码/路径/配置",
                     evidence=desc, url=self.target, confidence="疑似")
            log("VULN", f"[信息泄露] {desc}")
            break  # 一个页面报一次即可

    def _dir_listing(self, r):
        body = r.text or ""
        if DIR_LISTING.search(body) and DIR_LISTING_STRUCTURE.search(body):
            self.add("信息泄露", "MEDIUM",
                     "开启了目录列表（Index of /），可枚举服务器文件",
                     url=self.target)
            log("VULN", "[配置错误] 目录列表开启")
