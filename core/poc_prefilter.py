"""
PoC 模板按指纹预筛选（优化项 2，纯函数，无网络）。

背景：modules/poc.py 原有默认选择是「内置模板全跑 + 指纹匹配的 nuclei
模板」，--poc-all 时则全库跑。本模块提供一层可选的预筛选：

  - 指纹命中产品时，tags / metadata.product / name 含该产品的模板
    排最前（priority=0）；
  - 通用模板（无明确产品归属，如纯 cve/rce/exposure 标签）保留
    （priority=1）；
  - 明确属于其它已知产品的模板，strict 模式下跳过（priority=2），
    prioritize 模式下只排到最后不跳过；
  - 无指纹、或只有弱指纹（Nginx/PHP/jQuery 这类基础设施/语言/前端库，
    无法排除其它产品藏在后面）时不误杀：全部保留。

是否启用由调用方决定（modules/poc.py 看 config.poc_prefilter，
默认 False，默认行为不变）。本模块不发任何请求、不读文件；
仅在批量筛选时 log 一行覆盖标注（跳过 N/总数 + 原因分布），
并可把统计挂到 ctx.prefilter_stats / result.prefilter_stats，
避免「预筛选静默砍掉大半模板、报告却像全覆盖」。
Author: 火柴 | GitHub: huocai250
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# 通用标签：不指向某个具体产品，带这类标签不算「产品模板」
GENERIC_TAGS = frozenset({
    "cve", "rce", "xss", "sqli", "ssrf", "lfi", "rfi", "xxe", "ssti",
    "exposure", "misconfig", "misconfiguration", "panel", "default-login",
    "default-credential", "default-credentials", "oob", "oast", "kev",
    "vkev", "vuln", "vulnerability", "network", "web", "http", "https",
    "api", "auth-bypass", "authentication-bypass", "file-upload",
    "upload", "lfi-rce", "info", "info-disclosure", "disclosure",
    "dos", "csrf", "idor", "sensitive", "config", "backup", "debug",
    "unauth", "unauthenticated", "injection", "deserialization",
    "traversal", "path-traversal", "open-redirect", "redirect",
    "crlf", "hpp", "smuggling", "cache", "cors", "jwt", "graphql",
    "headless", "javascript", "js", "tech", "detection", "detect",
    "fingerprint", "version", "waf", "cdn", "cloud", "osint",
    "hackerone", "huntr", "cnvd", "cnnvd", "vulhub", "poc", "exploit",
    "intrusive", "fuzz", "fuzzing", "brute-force", "bruteforce",
    "weak-password", "hardcoded", "backdoor", "webshell", "shell",
    "critical", "high", "medium", "low", "unknown", "other",
})

# 弱指纹：基础设施/语言/前端库/CDN/WAF。命中它们不能排除其它产品
# （WordPress 完全可以跑在 Nginx+PHP 后面），因此不触发 strict 跳过，
# 也不靠 name 子串去「命中」产品模板（Apache != Apache Tomcat）。
WEAK_TECHS = frozenset({
    "apache", "nginx", "iis", "litespeed", "openresty", "caddy",
    "traefik", "envoy", "gunicorn", "kestrel", "uvicorn", "php",
    "java", "python", "ruby", "node.js", "nodejs", "asp.net",
    "jquery", "bootstrap", "react", "vue.js", "vue", "angular",
    "cloudflare", "akamai", "fastly", "cloudfront", "google analytics",
    "tailwind css", "alpine.js", "htmx",
})

# 弱指纹类别（指纹 dict 带 category 时用）
WEAK_CATEGORIES = frozenset({"语言", "前端库", "CDN", "WAF", "分析"})

# 已知产品词表：tags/name 里出现这些词才算「明确产品模板」。
# 不在表内的未知标签不判产品归属（宁可多跑，不误杀）。
KNOWN_PRODUCTS = frozenset({
    "wordpress", "joomla", "drupal", "magento", "shopify", "dedecms",
    "discuz", "typecho", "ghost", "prestashop", "opencart", "sitecore",
    "aem", "liferay", "confluence", "jira", "mediawiki", "phpbb",
    "vbulletin", "umbraco", "strapi", "empirecms", "phpcms",
    "pbootcms", "metinfo", "eyoucms", "finecms", "thinkcmf", "halo",
    "ruoyi", "jeecgboot", "typo3", "contao", "processwire", "grav",
    "octobercms", "statamic", "kirby", "concretecms", "modx", "dnn",
    "discourse", "flarum", "xenforo", "woocommerce", "hugo", "jekyll",
    "hexo", "docusaurus", "mkdocs", "gitbook", "squarespace", "wix",
    "webflow", "tomcat", "weblogic", "websphere", "jboss", "wildfly",
    "jetty", "undertow", "spring", "springboot", "springcloud",
    "struts", "shiro", "laravel", "django", "flask", "express",
    "rails", "thinkphp", "symfony", "codeigniter", "cakephp", "yii",
    "nestjs", "nextjs", "nuxt", "gatsby", "remix", "astro",
    "sveltekit", "blazor", "livewire", "solr", "nacos", "redis",
    "mysql", "docker", "kubernetes", "k8s", "jenkins", "gitlab",
    "zabbix", "grafana", "kibana", "elasticsearch", "activemq",
    "rabbitmq", "phpmyadmin", "adminer", "jolokia", "smb", "ssh",
    "revealjs", "reveal.js", "yonyou", "u8", "checkpoint", "oracle",
    "log4j", "fastjson", "shiro", "weblogic_server", "seeyon",
    "weaver", "fanwei", "landray", "tongda", "zentao", "chandao",
    "metabase", "superset", "airflow", "dolphinscheduler", "xxl-job",
    "xxljob", "minio", "harbor", "nexus", "sonarqube", "artifactory",
    "confluence", "bitbucket", "bamboo", "teamcity", "argocd",
    "prometheus", "alertmanager", "consul", "vault", "etcd",
    "mongodb", "postgres", "postgresql", "mariadb", "mssql",
    "memcached", "couchdb", "cassandra", "hadoop", "spark", "flink",
    "kafka", "zookeeper", "dubbo", "grpc", "swagger", "actuator",
})

# 别名：指纹名 / 标签的不同写法互认
ALIASES = {
    "node.js": {"nodejs", "node"},
    "nodejs": {"node.js", "node"},
    "next.js": {"nextjs"},
    "nextjs": {"next.js"},
    "vue.js": {"vue", "vuejs"},
    "asp.net": {"aspnet"},
    "aspnet": {"asp.net"},
    "ruby on rails": {"rails", "rubyonrails"},
    "spring boot": {"springboot", "spring"},
    "springboot": {"spring boot", "spring"},
    "apache shiro": {"shiro"},
    "apache struts": {"struts", "struts2"},
    "kubernetes": {"k8s"},
    "k8s": {"kubernetes"},
    "elasticsearch": {"es"},
    "reveal.js": {"revealjs", "reveal"},
    "revealjs": {"reveal.js", "reveal"},
    "weblogic_server": {"weblogic"},
    "weblogic": {"weblogic_server"},
    "u8+": {"u8"},
    "dotnetnuke/dnn": {"dnn", "dotnetnuke"},
    "zend/laminas": {"zend", "laminas"},
    "ruoyi 若依": {"ruoyi"},
    "jeecgboot": {"jeecg"},
    "empirecms 帝国cms": {"empirecms"},
    "metinfo 米拓": {"metinfo"},
    "eyoucms 易优": {"eyoucms"},
    "safedog 安全狗": {"safedog"},
    "safeline 雷池": {"safeline"},
    "阿里云 cdn": {"aliyun"},
    "阿里云waf": {"aliyun"},
    "腾讯云waf": {"tencent"},
}

_CVE_YEAR_RE = re.compile(r"^cve\d{4}$")
_SPLIT_RE = re.compile(r"[^a-z0-9+#.]+")


def _clean(value) -> str:
    return str(value or "").strip().lower()


def normalize_tech(name) -> set:
    """把一个技术/产品名展开成可比对的变体集合。

    "Spring Boot" -> {spring boot, springboot, spring, boot}
    "Node.js"     -> {node.js, nodejs, node}
    "weblogic_server" -> {weblogic_server, weblogic, server}
    调用方比对时应忽略过短/过于通用的碎片（见 _meaningful）。
    """
    raw = _clean(name)
    if not raw:
        return set()
    out = {raw}
    out |= ALIASES.get(raw, set())
    parts = [p for p in _SPLIT_RE.split(raw.replace("_", " ")) if p]
    out |= set(parts)
    if len(parts) > 1:
        out.add("".join(parts))
        out.add("-".join(parts))
        out.add(" ".join(parts))
    # 去掉点号的连写：node.js -> nodejs，reveal.js -> revealjs
    out.add(raw.replace(".", "").replace("_", "").replace(" ", ""))
    # 每个变体的别名也带上
    for v in list(out):
        out |= ALIASES.get(v, set())
    return {v for v in out if v}


def _meaningful(variants) -> set:
    """过滤掉不能单独判产品归属的碎片（server/boot/js 等）。"""
    generic_fragments = {
        "server", "boot", "js", "net", "cms", "web", "app", "api",
        "framework", "platform", "cloud", "gateway", "admin",
        "portal", "system", "manager", "console", "core",
    }
    return {v for v in variants
            if len(v) >= 3 and v not in generic_fragments}


def fingerprint_entries(fingerprints) -> list:
    """统一指纹输入形态 -> [(name_lower, category_or_None), ...]

    接受：ScanContext.fingerprints 的 dict 列表、(name, category, ...)
    元组列表（match_fingerprints 的输出）、纯名字字符串列表/集合、
    {name: category} dict、单个字符串、None。
    """
    if not fingerprints:
        return []
    if isinstance(fingerprints, str):
        return [(_clean(fingerprints), None)]
    if isinstance(fingerprints, dict):
        # 单个指纹 dict 或 {name: category}
        if "name" in fingerprints:
            return [(_clean(fingerprints.get("name")),
                     fingerprints.get("category"))]
        return [(_clean(k), v) for k, v in fingerprints.items()]
    out = []
    for item in fingerprints:
        if isinstance(item, dict):
            name = _clean(item.get("name"))
            if name:
                out.append((name, item.get("category")))
        elif isinstance(item, (list, tuple)):
            if item and _clean(item[0]):
                out.append((_clean(item[0]),
                            item[1] if len(item) > 1 else None))
        elif item:
            out.append((_clean(item), None))
    # 去重保序
    seen, uniq = set(), []
    for e in out:
        if e[0] not in seen:
            seen.add(e[0])
            uniq.append(e)
    return uniq


def _is_weak(name: str, category) -> bool:
    if category and str(category) in WEAK_CATEGORIES:
        return True
    return name in WEAK_TECHS


def discriminating_fingerprints(fingerprints) -> list:
    """能用来排除其它产品的强指纹名（CMS/框架/中间件等）。"""
    return [n for n, c in fingerprint_entries(fingerprints)
            if not _is_weak(n, c)]


def template_tags(tpl) -> list:
    info = (tpl or {}).get("info") or {}
    tags = info.get("tags") or ""
    if isinstance(tags, list):
        return [t for t in (_clean(x) for x in tags) if t]
    return [t for t in (_clean(x) for x in str(tags).split(",")) if t]


def template_products(tpl) -> set:
    """模板明确声明的产品（metadata.product/products），展开变体。"""
    info = (tpl or {}).get("info") or {}
    md = info.get("metadata") or {}
    prod = md.get("product") or md.get("products") or []
    if isinstance(prod, str):
        prod = [prod]
    out = set()
    for p in prod if isinstance(prod, (list, tuple)) else []:
        for piece in str(p).split(","):
            out |= _meaningful(normalize_tech(piece))
    return out


def _known_product_keys(tpl) -> set:
    """模板的「明确产品归属」键集合：metadata 产品 + 已知产品标签
    + name 中出现的已知产品词。为空 = 通用模板。"""
    keys = set(template_products(tpl))
    for tag in template_tags(tpl):
        if tag in GENERIC_TAGS or _CVE_YEAR_RE.match(tag):
            continue
        variants = _meaningful(normalize_tech(tag))
        if variants & KNOWN_PRODUCTS or tag in KNOWN_PRODUCTS:
            keys |= variants
    info = (tpl or {}).get("info") or {}
    name = _clean(info.get("name"))
    if name:
        tokens = {t for t in _SPLIT_RE.split(name.replace("_", " ")) if t}
        joined = name.replace(" ", "").replace("-", "").replace(".", "")
        for prod in KNOWN_PRODUCTS:
            pnorm = prod.replace(".", "").replace("-", "").replace("_", "")
            if prod in tokens or (len(pnorm) >= 4 and pnorm in joined):
                keys |= _meaningful(normalize_tech(prod))
    return keys


def is_generic_template(tpl) -> bool:
    """无明确产品归属的模板（通用检测）恒保留。"""
    return not _known_product_keys(tpl)


@dataclass
class PrefilterDecision:
    template: dict
    action: str                 # keep / skip
    priority: int               # 0 指纹命中 / 1 通用 / 2 其它产品
    reason: str
    matched_on: tuple = ()      # 命中的指纹名
    reason_code: str = ""       # 机器可读原因分类（统计分布用）


@dataclass
class PrefilterResult:
    kept: list = field(default_factory=list)        # 已按 priority 排序
    skipped: list = field(default_factory=list)     # 被跳过的模板
    decisions: list = field(default_factory=list)   # PrefilterDecision
    mode: str = "strict"

    @property
    def stats(self) -> dict:
        """覆盖统计：总数/保留/跳过 + 优先级分布 + 跳过原因分布。"""
        by_pri, skipped_reasons, kept_reasons = {}, {}, {}
        for d in self.decisions:
            by_pri[d.priority] = by_pri.get(d.priority, 0) + 1
            code = d.reason_code or d.reason
            target = skipped_reasons if d.action == "skip" else kept_reasons
            target[code] = target.get(code, 0) + 1
        return {"total": len(self.decisions), "kept": len(self.kept),
                "skipped": len(self.skipped), "by_priority": by_pri,
                "mode": self.mode,
                "skipped_reasons": skipped_reasons,
                "kept_reasons": kept_reasons}

    def summary(self) -> str:
        """一行覆盖标注，如「预筛选跳过 12/100 模板（原因分布：…）」。"""
        s = self.stats
        reasons = "、".join(f"{k}×{v}" for k, v in
                            sorted(s["skipped_reasons"].items(),
                                   key=lambda kv: -kv[1]))
        line = (f"指纹预筛选（{self.mode}）跳过 {s['skipped']}/"
                f"{s['total']} 模板，保留 {s['kept']}")
        if reasons:
            line += f"（跳过原因分布：{reasons}）"
        return line


def classify_template(tpl, fingerprints, mode: str = "strict") -> PrefilterDecision:
    """判定单个模板在当前指纹下应跑还是跳过（纯函数）。"""
    entries = fingerprint_entries(fingerprints)
    if not entries:
        return PrefilterDecision(tpl, "keep", 1, "无指纹，不误杀全保留",
                                 reason_code="no_fingerprint")
    product_keys = _known_product_keys(tpl)
    tags = set(template_tags(tpl))
    info = (tpl or {}).get("info") or {}
    name_norm = _clean(info.get("name")).replace("-", " ")

    matched = []
    for fp_name, category in entries:
        variants = _meaningful(normalize_tech(fp_name))
        if not variants:
            continue
        if variants & product_keys or variants & tags:
            matched.append(fp_name)
            continue
        # name 子串命中只对强指纹算数（Apache 不命中 Apache Tomcat）
        if not _is_weak(fp_name, category):
            for v in variants:
                if len(v) >= 4 and v.replace("-", " ") in name_norm:
                    matched.append(fp_name)
                    break
    if matched:
        return PrefilterDecision(
            tpl, "keep", 0,
            f"指纹命中产品: {', '.join(sorted(set(matched)))}",
            tuple(sorted(set(matched))), reason_code="fingerprint_match")
    if not product_keys:
        return PrefilterDecision(tpl, "keep", 1, "通用模板，无明确产品归属",
                                 reason_code="generic")
    # 明确属于其它产品：只有存在强指纹时 strict 才跳过，
    # 只有弱指纹（Nginx/PHP…）时无法排除，保留但排最后。
    strong = [n for n, c in entries if not _is_weak(n, c)]
    if mode == "strict" and strong:
        return PrefilterDecision(
            tpl, "skip", 2,
            f"产品不匹配（模板产品 {sorted(product_keys)[:4]}，"
            f"指纹 {strong}），strict 跳过",
            reason_code="product_mismatch")
    if mode != "strict":
        reason, code = "其它产品模板，prioritize 模式排最后保留", \
            "other_product_prioritized"
    else:
        reason, code = "只有弱指纹，无法排除其它产品，保留排最后", \
            "weak_fingerprint_only"
    return PrefilterDecision(tpl, "keep", 2, reason, reason_code=code)


def _publish_stats(result: PrefilterResult, ctx=None, scan_result=None,
                   emit_log: bool = True):
    """覆盖标注落地：挂 ctx/result 的 prefilter_stats 并 log 一行。

    调用方（modules/poc.py）传 ctx=self.ctx、scan_result=self.result
    即可让报告侧拿到跳过数与原因分布；不传时至少 log 可见，
    不静默砍模板。
    """
    stats = result.stats
    for target in (ctx, scan_result):
        if target is not None:
            try:
                target.prefilter_stats = stats
            except Exception:               # noqa: BLE001
                pass
    if emit_log and stats["total"]:
        try:
            from core.colors import log
            log("INFO", result.summary())
        except Exception:                   # noqa: BLE001
            pass
    return result


def prefilter_templates(templates, fingerprints, mode: str = "strict",
                        ctx=None, scan_result=None,
                        emit_log: bool = True) -> PrefilterResult:
    """批量预筛选。

    mode: "strict"（默认，明确不匹配的跳过）/ "prioritize"
    （全保留，只排序）/ "off"（原样返回）。
    kept 按 (priority, 原始顺序) 排序：指纹命中 > 通用 > 其它产品。
    ctx/scan_result 可选：传入则把 stats 挂到其 prefilter_stats；
    emit_log 默认 True，log 输出跳过数/总数与原因分布。
    """
    templates = list(templates or [])
    if mode == "off":
        decisions = [PrefilterDecision(t, "keep", 1, "预筛选关闭",
                                       reason_code="prefilter_off")
                     for t in templates]
        return _publish_stats(
            PrefilterResult(kept=templates, skipped=[],
                            decisions=decisions, mode=mode),
            ctx, scan_result, emit_log)
    if mode not in ("strict", "prioritize"):
        raise ValueError(f"未知预筛选模式: {mode!r}（strict/prioritize/off）")
    decisions = [classify_template(t, fingerprints, mode) for t in templates]
    kept_idx = [i for i, d in enumerate(decisions) if d.action == "keep"]
    kept_idx.sort(key=lambda i: (decisions[i].priority, i))
    return _publish_stats(
        PrefilterResult(
            kept=[templates[i] for i in kept_idx],
            skipped=[d.template for d in decisions if d.action == "skip"],
            decisions=decisions, mode=mode),
        ctx, scan_result, emit_log)


def select_templates(templates, fingerprints, mode: str = "strict",
                     ctx=None, scan_result=None) -> list:
    """只要保留列表时的便捷入口（统计仍挂 ctx/result 并 log）。"""
    return prefilter_templates(templates, fingerprints, mode,
                               ctx=ctx, scan_result=scan_result).kept
