"""
模块注册表（v14）

v13 及以前，新增一个模块要手工改三处：modules/__init__.py 的 import、__all__，
core/engine.py 的 PLAN，以及 total_checks() 里那组常量统计。v13 加 UploadScanner
时 import 行空格对不上就漏了一次。

现在只有一个地方：ORDER 里登记执行顺序，DISPLAY 里登记中文名。
漏登记不会静默 —— missing_meta() 会报出来，tests/test_units.py 里有断言。
Author: 火柴 | GitHub: huocai250
"""
import os

_CACHE = {"list": None, "by_name": None}

# 执行顺序（爬虫/指纹先行；被动检测居中；主动注入在后；服务级利用最后；重型扫描收尾）
ORDER = [
    # 信息收集 / 指纹
    "crawler", "info", "fingerprint", "waf", "cveversion",
    # 被动配置 / 传输 / 泄露
    "headers", "headerpolicy", "ssl", "csp", "cookiesec",
    "sensitive", "pii", "jssecrets", "domxss", "misconfig", "frontend",
    "wellknown", "takeover", "apidocs", "apispec", "websocket", "sourcecode",
    "debugendp", "deserial", "sensitivecache", "templates", "methods",
    "graphql", "graphqldeep", "graphqljwt", "hostheader", "jwt", "jwtadv",
    "jwtstatic", "cms", "oauth",
    "oauthmisconfig", "backupfiles", "debugendpoints", "yamlrules",
    "cors",
    # 主动注入 / 漏洞
    "corsadv", "csrf", "hpp", "verbtamper", "session", "redirect", "crlf",
    "headerinj", "cachepoison", "cachedeception", "csvinj", "sqli", "nosqli",
    "ldapi", "xpathi", "xss", "ssi", "eli", "protopollution", "lfi",
    "phpwrapper", "traversal", "xxe", "ssrf", "log4shell", "upload",
    "logpoison", "authz", "httpsmuggle", "massassign", "ratelimit",
    # 服务级利用：中间件 / 数据库 / 缓存 / 容器 / 远程登录
    "jolokia", "solr", "nacos", "es", "activemq", "tomcat", "redis",
    "mysql", "docker", "k8s", "ssh", "smb",
    # PoC 自动化验证
    "poc",
    # 重型主动扫描
    "exposure", "subdomain", "ports", "dirbust",
    # 战利品复用（最后跑：需要前面收集到的凭据）
    "reuse",
]

DISPLAY = {
    "crawler": "爬虫", "info": "信息收集", "fingerprint": "指纹识别",
    "cveversion": "版本漏洞提示", "waf": "WAF识别", "headers": "安全头检测", "headerpolicy": "安全头策略深度",
    "ssl": "SSL/TLS", "csp": "CSP评估", "cookiesec": "Cookie深度分析",
    "sensitive": "敏感信息", "pii": "全站PII/密钥", "jssecrets": "JS密钥/端点",
    "domxss": "DOM XSS分析", "misconfig": "配置错误", "frontend": "前端安全",
    "wellknown": "robots/well-known", "takeover": "子域名接管", "apidocs": "API文档发现",
    "apispec": "OpenAPI驱动测试", "websocket": "WebSocket检测",
    "sourcecode": "源码泄露", "debugendp": "调试端点",
    "deserial": "反序列化指示", "upload": "文件上传/WebShell",
    "sensitivecache": "敏感页缓存", "templates": "模板签名库",
    "methods": "HTTP方法", "verbtamper": "动词篡改/WebDAV", "graphql": "GraphQL",
    "graphqldeep": "GraphQL深度", "graphqljwt": "GraphQL/JWT增强",
    "hostheader": "Host头注入", "jwt": "JWT安全",
    "jwtadv": "JWT高级分析", "jwtstatic": "JWT静态检测",
    "cms": "CMS专项", "oauth": "OAuth配置", "cors": "CORS",
    "oauthmisconfig": "OAuth配置错误深度", "backupfiles": "备份文件暴露",
    "debugendpoints": "调试端点扩面", "yamlrules": "自定义YAML规则",
    "massassign": "批量赋值", "ratelimit": "速率限制缺失",
    "corsadv": "CORS高级绕过", "csrf": "CSRF", "hpp": "参数污染",
    "redirect": "开放重定向", "crlf": "CRLF注入", "headerinj": "邮件头注入",
    "cachepoison": "缓存投毒", "cachedeception": "缓存欺骗", "csvinj": "CSV公式注入",
    "sqli": "SQL注入", "nosqli": "NoSQL注入", "ldapi": "LDAP注入",
    "xpathi": "XPath注入", "xss": "XSS", "ssi": "SSI注入", "eli": "表达式注入",
    "protopollution": "原型链污染", "session": "会话固定",
    "lfi": "LFI/命令注入", "phpwrapper": "PHP包装器", "traversal": "路径穿越",
    "xxe": "XXE注入", "ssrf": "SSRF", "log4shell": "Log4Shell",
    "exposure": "敏感路径暴露", "poc": "PoC自动化验证", "logpoison": "日志投毒RCE",
    "authz": "越权访问（双账号）", "httpsmuggle": "HTTP请求走私时序探测",
    "redis": "Redis未授权", "mysql": "MySQL弱口令", "tomcat": "Tomcat管理器",
    "activemq": "ActiveMQ文件写", "jolokia": "Jolokia", "nacos": "Nacos",
    "solr": "Solr模板注入", "es": "Elasticsearch",
    "docker": "Docker API", "k8s": "Kubernetes", "ssh": "SSH弱口令", "smb": "SMB",
    "reuse": "凭据复用",
    "subdomain": "子域名枚举", "ports": "端口扫描", "dirbust": "目录枚举",
}


def _discover():
    """导入 modules 包并取出所有扫描器类（优先用 __all__）。"""
    import modules as pkg

    names = getattr(pkg, "__all__", None)
    if not names:
        names = [n for n in dir(pkg) if n.endswith("Scanner") or n in
                 ("Crawler", "InfoGatherer", "Fingerprinter", "HeaderChecker",
                  "HeaderPolicyScanner", "SSLChecker", "DirBuster")]
    classes = []
    for n in names:
        cls = getattr(pkg, n, None)
        if isinstance(cls, type):
            classes.append(cls)
    return classes


def all_scanners():
    """返回按 ORDER 排好序的扫描器类列表。"""
    if _CACHE["list"] is not None:
        return list(_CACHE["list"])
    classes = _discover()
    index = {name: i for i, name in enumerate(ORDER)}

    def key(cls):
        name = getattr(cls, "name", cls.__name__)
        return (index.get(name, len(ORDER) + 5), name)

    classes.sort(key=key)
    _CACHE["list"] = classes
    _CACHE["by_name"] = {getattr(c, "name", c.__name__): c for c in classes}
    return list(classes)


def by_name():
    if _CACHE["by_name"] is None:
        all_scanners()
    return dict(_CACHE["by_name"])


def get(name):
    return by_name().get(name)


def display_name(name):
    return DISPLAY.get(name, name)


def missing_meta():
    """返回（缺 ORDER 登记, 缺 DISPLAY 登记）的模块名，供测试断言。"""
    names = [getattr(c, "name", c.__name__) for c in all_scanners()]
    order_set = set(ORDER)
    display_set = set(DISPLAY)
    return ([n for n in names if n not in order_set],
            [n for n in names if n not in display_set])


def _root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def checks_total(cfg=None) -> int:
    """统计内置检测规则/签名总量，用于向用户如实展示覆盖面。"""
    n = 0
    try:
        from core.data.exposures import EXPOSURES
        n += len(EXPOSURES)
    except Exception:
        pass
    try:
        from core.template_engine import load_templates, count_checks
        dirs = [os.path.join(_root(), "templates")]
        if cfg and getattr(cfg, "templates_dir", None):
            dirs.append(cfg.templates_dir)
        n += count_checks(load_templates(dirs))
    except Exception:
        pass
    for modpath, attr in [("modules.dirbust", "BUILTIN_WORDLIST"),
                          ("modules.ports", "PORTS"),
                          ("modules.fingerprint", "FINGERPRINTS"),
                          ("modules.subdomain", "DEFAULT_SUBS"),
                          ("modules.apidocs", "API_ENDPOINTS")]:
        try:
            mod = __import__(modpath, fromlist=[attr])
            n += len(getattr(mod, attr))
        except Exception:
            pass
    try:
        from modules.sensitive import PATTERNS, EXPOSED_FILES
        n += len(PATTERNS) + len(EXPOSED_FILES)
    except Exception:
        pass
    try:
        from modules.poc import BUILTIN_DIR, CUSTOM_DIR, INDEX_FILE
        import json as _json
        if os.path.isfile(INDEX_FILE):
            with open(INDEX_FILE, encoding="utf-8") as f:
                data = _json.load(f)
            if isinstance(data, dict):
                n += data.get("count") or len(data.get("templates", []))
            else:
                n += len(data)
        for d in (BUILTIN_DIR, CUSTOM_DIR):
            if os.path.isdir(d):
                from core.poc_engine import load_poc_dirs
                n += len(load_poc_dirs([d], index_file=None, use_index=False))
    except Exception:
        pass
    # 各注入模块的载荷/签名集合（数据表，不是结构债：这里只做加总）
    for modname, attrs in PAYLOAD_TABLE.items():
        try:
            mod = __import__("modules." + modname, fromlist=["*"])
        except Exception:
            continue
        for a in attrs:
            v = getattr(mod, a, None)
            if v:
                try:
                    n += len(v)
                except TypeError:
                    pass
    # 新模块自报规则数
    for cls in all_scanners():
        counter = getattr(cls, "payloads", None)
        if callable(counter):
            try:
                n += int(counter())
            except Exception:
                pass
    return n


# 模块 → 计入统计的常量名（新增注入类模块时在此登记一行）
PAYLOAD_TABLE = {
    "sqli": ["ERROR_PAYLOADS", "BOOLEAN_PAYLOADS", "TIME_PAYLOADS", "ERROR_PATTERNS"],
    "xss": ["REFLECTED_PAYLOADS", "SSTI_PAYLOADS", "DOM_INDICATORS"],
    "lfi": ["LFI_PAYLOADS", "CMD_PAYLOADS", "LFI_SIGNATURES", "CMD_SIGNATURES"],
    "redirect": ["REDIRECT_PAYLOADS", "REDIRECT_PARAMS"],
    "traversal": ["TRAVERSALS"],
    "crlf": ["PAYLOADS"],
    "log4shell": ["HEADERS", "PARAMS"],
    "nosqli": ["ERROR_SIGNS", "BOOL_PAIRS"],
    "ldap_xpath": ["LDAP_ERRORS", "XPATH_ERRORS"],
    "ssi": ["PROBES"],
    "headerinj": ["MAIL_PARAMS", "HEADER_ERRORS"],
    "sourcecode": ["SOURCE_CHECKS"],
    "phpwrappers": ["FILE_PARAMS"],
    "dom_xss": ["SOURCES", "SINKS"],
    "verbtamper": ["OVERRIDE_HEADERS"],
    "header_policy": ["CHECKS"],
    "redis_exploit": ["DEFAULT_PORTS"],
    "mysql_exploit": ["DEFAULT_USERS", "DEFAULT_PASSWORDS"],
    "tomcat_exploit": ["CREDS", "MANAGER_PATHS"],
    "activemq_exploit": ["MOVE_DESTS"],
    "jolokia_exploit": ["LIST_PATHS"],
    "nacos_exploit": ["DEFAULT_CREDS"],
    "logpoison": ["LOG_PATHS", "FILE_PARAMS"],
    "apispec": ["SPEC_PATHS", "PARAM_ERROR_PATTERNS"],
    "hpp": ["VARIANTS"],
    "httpsmuggle": ["PROBES"],
    "authz": ["PROTECTED_HINTS"],
    "docker_exploit": ["API_PATHS", "ESCAPE_CHECKS"],
    "k8s_exploit": ["API_PATHS", "KUBELET_PATHS"],
    "ssh_exploit": ["DEFAULT_USERS", "DEFAULT_PASSWORDS"],
    "smb_exploit": ["DEFAULT_USERS", "DEFAULT_PASSWORDS"],
    "reuse": ["TARGET_SERVICES"],
}

# 模块「最高可能产出等级」（v14.2）：用于 --min-severity 降噪。
# 未登记的模块按 HIGH 处理（宁可多跑，不漏中高危）。
SEVERITY_CEILING = {
    "info": "INFO",
    "waf": "INFO",
    "headerpolicy": "LOW",
    "hpp": "LOW",
    "cveversion": "LOW",
    "wellknown": "MEDIUM",
    "frontend": "MEDIUM",
    "csp": "MEDIUM",
    "sensitivecache": "MEDIUM",
    "pii": "MEDIUM",
    "websocket": "MEDIUM",
    "redirect": "MEDIUM",
    "hostheader": "MEDIUM",
    "deserial": "HIGH",
    "session": "MEDIUM",
    "csrf": "MEDIUM",
    "ratelimit": "LOW",
}


def ceiling(name: str) -> str:
    """该模块最高能产出的等级（大写）。"""
    return SEVERITY_CEILING.get(name, "HIGH")


def modules_below(floor: str) -> list:
    """在给定门槛下无需运行的模块名（它们只会产出更低等级）。"""
    from core.severity import rank
    limit = rank(floor)
    return [n for n in ORDER if rank(ceiling(n)) < limit]
