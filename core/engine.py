"""
扫描引擎：单目标扫描主循环（被 CLI / 批量 / Web UI 共用）
Author: 火柴 | GitHub: huocai250
"""
import os
import time
from concurrent.futures import ThreadPoolExecutor

from core.config import ScanConfig
from core.result import ScanResult
from core.scanner import ScanContext
from core.colors import log, raw, Colors
from core.plugins import load_plugins
from core.chains import run_pivots, build_chains

from modules import (
    Crawler, InfoGatherer, Fingerprinter, CVEVersionScanner, HeaderChecker,
    HeaderPolicyScanner, SSLChecker, SensitiveInfoScanner, PIIScanner,
    JSSecretScanner, ExposureScanner, TemplateScanner, MisconfigScanner,
    PoCScanner,
    FrontendScanner, DOMXSSScanner, CSPScanner, CookieScanner, WellKnownScanner,
    TakeoverScanner, APIDocsScanner, WebSocketScanner, SourceDisclosureScanner,
    DebugEndpointScanner, DeserializationScanner, SessionScanner,
    SensitiveCacheScanner, MethodScanner, VerbTamperingScanner, GraphQLScanner,
    GraphQLDeepScanner, JWTAdvancedScanner, HostHeaderScanner, JWTScanner,
    CMSScanner, CORSScanner, CORSAdvancedScanner, CSRFScanner,
    HTTPParamPollutionScanner, OpenRedirectScanner, CRLFScanner,
    HeaderInjectionScanner, CSVFormulaScanner, CachePoisonScanner,
    CacheDeceptionScanner, OAuthScanner, SQLiScanner, NoSQLiScanner,
    LDAPInjectionScanner, XPathInjectionScanner, XSSScanner, SSIScanner,
    ProtoPollutionScanner, ELInjectionScanner, LFIScanner, PHPWrapperScanner,
    PathTraversalScanner, XXEScanner, SSRFScanner, Log4ShellScanner,
    SubdomainScanner, PortScanner, DirBuster, UploadScanner,
    LogPoisonScanner, RedisExploitScanner, MySQLExploitScanner,
    TomcatExploitScanner, ActiveMQExploitScanner, JolokiaExploitScanner,
    NacosExploitScanner, SolrExploitScanner, ElasticsearchExploitScanner,
)

# 扫描执行顺序（爬虫/指纹先行；被动检测居中；主动注入模块在后）
PLAN = [
    # 信息收集 / 指纹
    Crawler, InfoGatherer, Fingerprinter, CVEVersionScanner,
    # 被动配置 / 传输 / 泄露
    HeaderChecker, HeaderPolicyScanner, SSLChecker, CSPScanner, CookieScanner,
    SensitiveInfoScanner, PIIScanner, JSSecretScanner, DOMXSSScanner,
    MisconfigScanner, FrontendScanner, WellKnownScanner, TakeoverScanner,
    APIDocsScanner, WebSocketScanner, SourceDisclosureScanner, DebugEndpointScanner,
    DeserializationScanner, SensitiveCacheScanner, TemplateScanner, MethodScanner,
    GraphQLScanner, GraphQLDeepScanner, HostHeaderScanner, JWTScanner,
    JWTAdvancedScanner, CMSScanner, OAuthScanner, CORSScanner,
    # 主动注入 / 漏洞
    CORSAdvancedScanner, CSRFScanner, HTTPParamPollutionScanner, VerbTamperingScanner,
    SessionScanner, OpenRedirectScanner, CRLFScanner, HeaderInjectionScanner,
    CachePoisonScanner, CacheDeceptionScanner, CSVFormulaScanner, SQLiScanner,
    NoSQLiScanner, LDAPInjectionScanner, XPathInjectionScanner, XSSScanner,
    SSIScanner, ELInjectionScanner, ProtoPollutionScanner, LFIScanner,
    PHPWrapperScanner, PathTraversalScanner, XXEScanner, SSRFScanner, Log4ShellScanner,
    UploadScanner, LogPoisonScanner,
    # 服务级利用（v13）：中间件 / 数据库 / 缓存
    JolokiaExploitScanner, SolrExploitScanner, NacosExploitScanner,
    ElasticsearchExploitScanner, ActiveMQExploitScanner, TomcatExploitScanner,
    RedisExploitScanner, MySQLExploitScanner,
    # PoC 自动化验证（v12）
    PoCScanner,
    # 重型主动扫描
    ExposureScanner, SubdomainScanner, PortScanner, DirBuster,
]

DISPLAY = {
    "crawler": "爬虫", "info": "信息收集", "fingerprint": "指纹识别",
    "cveversion": "版本漏洞提示", "headers": "安全头检测", "headerpolicy": "安全头策略深度",
    "ssl": "SSL/TLS", "csp": "CSP评估", "cookiesec": "Cookie深度分析",
    "sensitive": "敏感信息", "pii": "全站PII/密钥", "jssecrets": "JS密钥/端点",
    "domxss": "DOM XSS分析", "misconfig": "配置错误", "frontend": "前端安全",
    "wellknown": "robots/well-known", "takeover": "子域名接管", "apidocs": "API文档发现",
    "websocket": "WebSocket检测", "sourcecode": "源码泄露", "debugendp": "调试端点",
    "deserial": "反序列化指示", "upload": "文件上传/WebShell", "sensitivecache": "敏感页缓存", "templates": "模板签名库",
    "methods": "HTTP方法", "verbtamper": "动词篡改/WebDAV", "graphql": "GraphQL",
    "graphqldeep": "GraphQL深度", "hostheader": "Host头注入", "jwt": "JWT安全",
    "jwtadv": "JWT高级分析", "cms": "CMS专项", "oauth": "OAuth配置", "cors": "CORS",
    "corsadv": "CORS高级绕过", "csrf": "CSRF", "hpp": "参数污染", "redirect": "开放重定向",
    "crlf": "CRLF注入", "headerinj": "邮件头注入", "cachepoison": "缓存投毒",
    "cachedeception": "缓存欺骗", "csvinj": "CSV公式注入", "sqli": "SQL注入",
    "nosqli": "NoSQL注入", "ldapi": "LDAP注入", "xpathi": "XPath注入", "xss": "XSS",
    "ssi": "SSI注入", "eli": "表达式注入", "protopollution": "原型链污染", "session": "会话固定",
    "lfi": "LFI/命令注入", "phpwrapper": "PHP包装器", "traversal": "路径穿越",
    "xxe": "XXE注入", "ssrf": "SSRF", "log4shell": "Log4Shell", "exposure": "敏感路径暴露",
    "poc": "PoC自动化验证", "logpoison": "日志投毒RCE",
    "redis": "Redis未授权", "mysql": "MySQL弱口令", "tomcat": "Tomcat管理器",
    "activemq": "ActiveMQ文件写", "jolokia": "Jolokia", "nacos": "Nacos",
    "solr": "Solr模板注入", "es": "Elasticsearch",
    "subdomain": "子域名枚举", "ports": "端口扫描", "dirbust": "目录枚举",
}


def display_name(name):
    return DISPLAY.get(name, name)


def total_checks(cfg=None) -> int:
    """统计内置检测规则/签名总量，用于向用户如实展示覆盖面。"""
    n = 0
    try:
        from core.data.exposures import EXPOSURES
        n += len(EXPOSURES)
    except Exception:
        pass
    try:
        from core.template_engine import load_templates, count_checks
        dirs = [os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                             "templates")]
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
    # v12: PoC 模板库
    try:
        from modules.poc import BUILTIN_DIR, CUSTOM_DIR, INDEX_FILE
        import json as _json
        if os.path.isfile(INDEX_FILE):
            with open(INDEX_FILE, encoding="utf-8") as f:
                data = _json.load(f)
            if isinstance(data, dict):
                data = data.get("templates", [])
            n += len(data)
        for d in (BUILTIN_DIR, CUSTOM_DIR):
            if os.path.isdir(d):
                from core.poc_engine import load_poc_dirs
                n += len(load_poc_dirs([d], index_file=None, use_index=False))
    except Exception:
        pass
    # 各注入/检测模块的载荷与签名集合（粗略计入）
    try:
        from modules import (sqli, xss, lfi, redirect, traversal, crlf, log4shell,
                             nosqli, ldap_xpath, ssi, headerinj, sourcecode,
                             phpwrappers, dom_xss, cors_advanced, verbtamper,
                             header_policy)
        for mod, attrs in [
            (sqli, ["ERROR_PAYLOADS", "BOOLEAN_PAYLOADS", "TIME_PAYLOADS", "ERROR_PATTERNS"]),
            (xss, ["REFLECTED_PAYLOADS", "SSTI_PAYLOADS", "DOM_INDICATORS"]),
            (lfi, ["LFI_PAYLOADS", "CMD_PAYLOADS", "LFI_SIGNATURES", "CMD_SIGNATURES"]),
            (redirect, ["REDIRECT_PAYLOADS", "REDIRECT_PARAMS"]),
            (traversal, ["TRAVERSALS"]), (crlf, ["PAYLOADS"]),
            (log4shell, ["HEADERS", "PARAMS"]),
            (nosqli, ["ERROR_SIGNS", "BOOL_PAIRS"]),
            (ldap_xpath, ["LDAP_ERRORS", "XPATH_ERRORS"]),
            (ssi, ["PROBES"]), (headerinj, ["MAIL_PARAMS", "HEADER_ERRORS"]),
            (sourcecode, ["SOURCE_CHECKS"]), (phpwrappers, ["FILE_PARAMS"]),
            (dom_xss, ["SOURCES", "SINKS"]), (cors_advanced, []),
            (verbtamper, ["OVERRIDE_HEADERS"]), (header_policy, ["CHECKS"]),
        ]:
            for a in attrs:
                v = getattr(mod, a, None)
                if v:
                    n += len(v)
    except Exception:
        pass
    # v13 服务级利用模块的字典/签名
    try:
        from modules import (redis_exploit, mysql_exploit, tomcat_exploit,
                             activemq_exploit, jolokia_exploit, nacos_exploit,
                             logpoison)
        for mod, attrs in [
            (redis_exploit, ["DEFAULT_PORTS"]),
            (mysql_exploit, ["DEFAULT_USERS", "DEFAULT_PASSWORDS"]),
            (tomcat_exploit, ["CREDS", "MANAGER_PATHS"]),
            (activemq_exploit, ["MOVE_DESTS"]),
            (jolokia_exploit, ["LIST_PATHS"]),
            (nacos_exploit, ["DEFAULT_CREDS"]),
            (logpoison, ["LOG_PATHS", "FILE_PARAMS"]),
        ]:
            for a in attrs:
                v = getattr(mod, a, None)
                if v:
                    n += len(v)
    except Exception:
        pass
    return n


def build_plan(cfg: ScanConfig):
    """返回本次扫描应运行的模块类列表（含插件、应用 skip/passive）。"""
    if getattr(cfg, "poc_only", False):
        plan = [PoCScanner]
    else:
        plan = list(PLAN)
    if cfg.plugins_dir:
        plan += load_plugins(cfg.plugins_dir)

    selected = []
    for cls in plan:
        name = getattr(cls, "name", cls.__name__)
        if name in cfg.skip:
            continue
        # --poc-only 为显式意图，优先级高于 --passive 的模块过滤
        if cfg.passive and not getattr(cls, "passive", False) \
                and not getattr(cfg, "poc_only", False):
            continue
        selected.append(cls)
    return selected


def run_scan(cfg: ScanConfig, progress=None, verbose=True) -> ScanResult:
    """对单个目标执行完整扫描并返回结果。"""
    result = ScanResult(cfg.normalized_target())
    ctx = ScanContext(cfg, result)
    plan = build_plan(cfg)
    total = len(plan)
    counter = {"i": 0}

    def run_module(cls):
        counter["i"] += 1
        i = counter["i"]
        name = getattr(cls, "name", cls.__name__)
        cn = display_name(name)
        if verbose:
            raw(f"\n{Colors.PURPLE}{'─'*55}{Colors.RESET}")
            log("INFO", f"▶ 模块 [{i}/{total}]: {Colors.BOLD}{cn}{Colors.RESET}")
        try:
            started = time.time()
            cls(ctx).run()
            cost = time.time() - started
            if verbose:
                log("INFO", f"✔ 完成 [{cn}] 用时 {cost:.1f}s"
                            f" | 累计发现 {len(result.findings)}")
        except KeyboardInterrupt:
            log("WARN", "用户中断，生成当前报告...")
            raise
        except Exception as e:                    # noqa: BLE001
            log("WARN", f"模块 [{cn}] 异常: {e}")
        if progress:
            try:
                progress(cn, i, total, len(result.findings))
            except Exception:                     # noqa: BLE001
                pass

    try:
        if getattr(cfg, "parallel", False) and len(plan) > 2:
            # 第一个模块（爬虫/信息收集）必须先跑，后续被动模块可并行
            run_module(plan[0])
            rest = plan[1:]
            passive = [c for c in rest if getattr(c, "passive", False)]
            active = [c for c in rest if not getattr(c, "passive", False)]
            if passive:
                log("INFO", f"并行执行 {len(passive)} 个被动模块"
                            f"（{min(6, cfg.threads)} 线程）")
                with ThreadPoolExecutor(max_workers=max(1, min(6, cfg.threads))) as ex:
                    list(ex.map(run_module, passive))
            for cls in active:
                run_module(cls)
        else:
            for cls in plan:
                run_module(cls)
    except KeyboardInterrupt:
        pass

    # 攻击链：先按发现补跑后续模块，再汇总成链
    if getattr(cfg, "chains", True):
        try:
            run_pivots(ctx, result)
            for chain in build_chains(result):
                result.add_chain(chain["name"], chain["severity"], chain["steps"],
                                 chain["evidence"], chain.get("findings", 0))
            if result.chains:
                log("INFO", f"攻击链: {len(result.chains)} 条 → "
                            + "；".join(c["name"] for c in result.chains))
        except Exception as e:                    # noqa: BLE001
            log("WARN", f"攻击链组装失败: {e}")

    result.store = ctx.store
    if ctx.store:
        log("INFO", f"战利品汇总: {ctx.store.summary_line()}")

    result.finish()
    return result
