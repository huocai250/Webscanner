"""
发现分类的唯一事实来源（v14）

v13 及以前，`self.add("SQL 注入", ...)` 这类分类字符串以裸字面量散落在 73 个模块里，
共 182 处；chains.py / remediation.py / report.py 又各自抄一遍。改名要全局搜索，
而 `"SQL注入"` 与 `"SQL 注入"` 这种一字之差会让攻击链静默失效（v13 就存在）。

现在：所有分类在 Category 里定义一次，模块仍可传历史字面量（normalize 会映射到规范名），
新代码一律用 Category.XXX。chains / remediation / 报告只引用常量。
Author: 火柴 | GitHub: huocai250
"""


class Category:
    """发现分类常量。值即报告里显示的中文名，改动需同步 CHANGELOG。"""

    # 信息收集
    INFO = "信息收集"
    TECH = "技术栈"
    WAF = "WAF 检测"
    PORTS = "端口扫描"
    SUBDOMAIN = "子域名枚举"
    DIRBUST = "目录枚举"
    WELLKNOWN = "robots/well-known"

    # 配置 / 传输 / 前端
    HEADERS = "安全头缺失"
    HEADER_POLICY = "安全头策略"
    SSL = "SSL/TLS"
    COOKIE = "Cookie 安全"
    CSP = "CSP 配置"
    CORS = "CORS"
    CSRF = "CSRF"
    CLICKJACKING = "点击劫持"
    CACHE = "缓存策略"
    MISC = "配置错误"

    # 信息泄露
    LEAK = "信息泄露"
    SENSITIVE = "敏感信息泄露"
    EXPOSURE = "文件暴露"
    SOURCE = "源码泄露"
    DEBUG = "调试端点"
    JS_SECRET = "JS 密钥"
    PII = "PII 数据"
    API_DOC = "API 文档"
    API_SPEC = "API 规范"
    DESERIAL = "反序列化"
    TAKEOVER = "子域名接管"

    # 注入 / 客户端
    SQLI = "SQL 注入"
    NOSQLI = "NoSQL 注入"
    LDAP = "LDAP 注入"
    XPATH = "XPath 注入"
    XSS = "XSS"
    SSTI = "SSTI"
    ELI = "表达式注入"
    SSI = "SSI 注入"
    LFI = "文件包含"
    CMD = "命令注入"
    TRAVERSAL = "路径穿越"
    XXE = "XXE 注入"
    SSRF = "SSRF"
    LOG4SHELL = "Log4Shell"
    UPLOAD = "文件上传"
    LOGPOISON = "日志投毒 RCE"
    PROTO = "原型链污染"

    # 协议 / 逻辑
    REDIRECT = "开放重定向"
    CRLF = "CRLF 注入"
    HEADERINJ = "邮件头注入"
    HOSTHEADER = "Host 头注入"
    METHODS = "HTTP 方法"
    VERBTAMPER = "动词篡改"
    HPP = "参数污染"
    GRAPHQL = "GraphQL"
    OAUTH = "OAuth 配置"
    SESSION = "会话固定"
    CSVI = "CSV 公式注入"
    CACHEPOISON = "缓存投毒"
    CACHEDECEPTION = "缓存欺骗"
    WEBSOCKET = "WebSocket"
    JWT = "JWT 安全"
    AUTHZ = "越权访问"
    HTTP_SMUGGLING = "HTTP 请求走私"
    FRONTEND = "前端安全"
    CMS = "CMS 专项"
    CVE = "版本漏洞"
    POC = "PoC验证"

    # 服务级利用
    REDIS = "Redis 未授权"
    MYSQL = "MySQL 弱口令"
    TOMCAT = "Tomcat 管理器"
    ACTIVEMQ = "ActiveMQ 文件写"
    JOLOKIA = "Jolokia 未授权"
    NACOS_AUTH = "Nacos 未授权"
    NACOS_WEAK = "Nacos 弱口令"
    SOLR = "Solr 模板注入"
    ELASTIC = "Elasticsearch 未授权"
    DOCKER = "Docker 未授权"
    K8S = "Kubernetes 未授权"
    SERVICE = "服务暴露"
    SSH = "SSH 弱口令"
    SMB = "SMB 弱口令"
    REUSE = "凭据复用"


# 历史字面量 / 简写 → 规范名。新增别名只加这里，不动模块。
ALIASES = {
    "SQL注入": Category.SQLI,
    "SQL 注入": Category.SQLI,
    "NoSQL注入": Category.NOSQLI,
    "LDAP注入": Category.LDAP,
    "XPath注入": Category.XPATH,
    "XXE注入": Category.XXE,
    "SSI注入": Category.SSI,
    "CRLF注入": Category.CRLF,
    "Host头注入": Category.HOSTHEADER,
    "邮件头注入": Category.HEADERINJ,
    "表达式注入": Category.ELI,
    "命令执行": Category.CMD,
    "文件读取": Category.LFI,
    "任意文件读取": Category.LFI,
    "敏感信息": Category.SENSITIVE,
    "敏感路径暴露": Category.EXPOSURE,
    "目录遍历": Category.DIRBUST,
    "端口": Category.PORTS,
    "指纹": Category.TECH,
    "子域名": Category.SUBDOMAIN,
    "反序列化指示": Category.DESERIAL,
    "HTTP方法": Category.METHODS,
    "动词篡改/WebDAV": Category.VERBTAMPER,
    "SMB服务": Category.SERVICE,
    "SSH服务": Category.SERVICE,
    "服务指纹": Category.SERVICE,
    "安全头": Category.HEADERS,
    "安全头策略深度": Category.HEADER_POLICY,
    "Cookie深度分析": Category.COOKIE,
    "CSP评估": Category.CSP,
    "配置提示": Category.MISC,
    "PoC验证": Category.POC,
    "Redis未授权": Category.REDIS,
    "MySQL弱口令": Category.MYSQL,
    "Tomcat管理器": Category.TOMCAT,
    "ActiveMQ文件写": Category.ACTIVEMQ,
    "Jolokia": Category.JOLOKIA,
    "Nacos": Category.NACOS_WEAK,
    "Solr模板注入": Category.SOLR,
    "Elasticsearch": Category.ELASTIC,
    "JWT高级分析": Category.JWT,
    "JWT 伪造": Category.JWT,
    "日志投毒RCE": Category.LOGPOISON,
    "文件上传/WebShell": Category.UPLOAD,
    "敏感页缓存": Category.CACHE,
    "越权": Category.AUTHZ,
    "水平越权": Category.AUTHZ,
    "请求走私": Category.HTTP_SMUGGLING,
    "HTTP走私": Category.HTTP_SMUGGLING,
}

# 报告里按 INFO 权重计分（几乎不代表风险）的分类
INFO_CATEGORIES = frozenset({
    Category.HEADERS, Category.HEADER_POLICY, Category.LEAK, Category.INFO,
    Category.COOKIE, Category.MISC, Category.TECH, Category.PORTS,
    Category.DIRBUST, Category.SUBDOMAIN, Category.WELLKNOWN,
    Category.FRONTEND, Category.METHODS, Category.API_DOC, Category.WAF,
})

# OWASP Top 10 2021 映射（报告与 SARIF 用）
OWASP = {
    Category.SQLI: "A03:2021 Injection",
    Category.NOSQLI: "A03:2021 Injection",
    Category.LDAP: "A03:2021 Injection",
    Category.XPATH: "A03:2021 Injection",
    Category.XSS: "A03:2021 Injection",
    Category.SSTI: "A03:2021 Injection",
    Category.ELI: "A03:2021 Injection",
    Category.SSI: "A03:2021 Injection",
    Category.CMD: "A03:2021 Injection",
    Category.XXE: "A05:2021 Security Misconfiguration",
    Category.LFI: "A01:2021 Broken Access Control",
    Category.TRAVERSAL: "A01:2021 Broken Access Control",
    Category.AUTHZ: "A01:2021 Broken Access Control",
    Category.HTTP_SMUGGLING: "A05:2021 Security Misconfiguration",
    Category.REDIRECT: "A01:2021 Broken Access Control",
    Category.CSRF: "A01:2021 Broken Access Control",
    Category.CORS: "A05:2021 Security Misconfiguration",
    Category.HEADERS: "A05:2021 Security Misconfiguration",
    Category.HEADER_POLICY: "A05:2021 Security Misconfiguration",
    Category.MISC: "A05:2021 Security Misconfiguration",
    Category.CSP: "A05:2021 Security Misconfiguration",
    Category.TAKEOVER: "A05:2021 Security Misconfiguration",
    Category.SSRF: "A10:2021 SSRF",
    Category.DESERIAL: "A08:2021 Software and Data Integrity Failures",
    Category.SSL: "A02:2021 Cryptographic Failures",
    Category.JWT: "A02:2021 Cryptographic Failures",
    Category.SENSITIVE: "A02:2021 Cryptographic Failures",
    Category.PII: "A02:2021 Cryptographic Failures",
    Category.JS_SECRET: "A02:2021 Cryptographic Failures",
    Category.UPLOAD: "A04:2021 Insecure Design",
    Category.LOGPOISON: "A03:2021 Injection",
    Category.LOG4SHELL: "A06:2021 Vulnerable and Outdated Components",
    Category.CVE: "A06:2021 Vulnerable and Outdated Components",
    Category.EXPOSURE: "A01:2021 Broken Access Control",
    Category.SOURCE: "A01:2021 Broken Access Control",
    Category.DEBUG: "A05:2021 Security Misconfiguration",
    Category.REDIS: "A01:2021 Broken Access Control",
    Category.MYSQL: "A07:2021 Identification and Authentication Failures",
    Category.SSH: "A07:2021 Identification and Authentication Failures",
    Category.SMB: "A07:2021 Identification and Authentication Failures",
    Category.SERVICE: "A05:2021 Security Misconfiguration",
    Category.TOMCAT: "A07:2021 Identification and Authentication Failures",
    Category.NACOS_WEAK: "A07:2021 Identification and Authentication Failures",
    Category.NACOS_AUTH: "A01:2021 Broken Access Control",
    Category.JOLOKIA: "A01:2021 Broken Access Control",
    Category.ELASTIC: "A01:2021 Broken Access Control",
    Category.DOCKER: "A01:2021 Broken Access Control",
    Category.K8S: "A01:2021 Broken Access Control",
    Category.ACTIVEMQ: "A01:2021 Broken Access Control",
    Category.SOLR: "A01:2021 Broken Access Control",
    Category.REUSE: "A01:2021 Broken Access Control",
}


def normalize(category):
    """把历史字面量映射到规范分类名；未知分类原样返回。"""
    if not category:
        return category
    text = str(category).strip()
    return ALIASES.get(text, text)


def owasp_of(category):
    return OWASP.get(normalize(category), "")


ALL = frozenset(v for k, v in vars(Category).items()
                if not k.startswith("_") and isinstance(v, str))
