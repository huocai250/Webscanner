"""
JavaScript 密钥/端点扫描模块（被动）
Author: 火柴 | GitHub: huocai250

抓取页面引用的 .js 文件，在其中检索硬编码密钥/令牌，并提取隐藏的 API 端点。
前端 JS 常泄露 API Key、内部接口路径等，是重要且常被忽视的攻击面。

A组增强：
  - 密钥规则扩充（云厂商/支付/IM/地图/AI 服务/国内云 AK 等）；
  - 通用赋值挖掘（apiKey/secret/token/client_secret 等键名 + 高熵值），
    带占位符过滤（your_/xxx/example/process.env 等不报）；
  - 同一规则多处命中逐条上报（去重+上限），不再只报第一处；
  - 内联 <script> 也扫；JS 里引用的 chunk/import/sourceMappingURL
    做一层同源跟进（上限控制）；
  - 端点提取覆盖 fetch/axios/ajax/XHR/WebSocket/模板字面量，
    并按敏感度（admin/internal/debug/upload/auth）优先展示。
被动约束不变：只抓页面已引用（及 JS 已引用）的同源资源，不猜路径、
不验证密钥可用性（no-exploit：挖到只报告脱敏证据，不拿去调用）。
"""
import math
import re
from urllib.parse import urljoin, urlparse

from core.scanner import BaseScanner
from core.colors import log
from modules.sensitive import PATTERNS   # 复用密钥正则

# JS 中提取 API 端点/路径
ENDPOINT_RE = re.compile(
    r'["\'`](/[a-zA-Z0-9_\-/]{2,}(?:\.(?:json|php|do|action|api))?'
    r'|https?://[a-zA-Z0-9.\-]+/[a-zA-Z0-9_\-/]{2,})["\'`]')

# fetch/axios/ajax/XHR 调用里的 URL（可含模板字面量 ${...} 占位）
CALL_URL_RE = re.compile(
    r'''(?:fetch|axios(?:\.(?:get|post|put|patch|delete|request))?'''
    r'''|\$\.(?:ajax|get|post|getJSON)|XMLHttpRequest|\.open)\s*\(\s*'''
    r'''(?:["'][A-Z]+["']\s*,\s*)?["'`]([^"'`]{2,200})["'`]''', re.I)
WS_RE = re.compile(r'["\'`](wss?://[^\s"\'`]{4,200})["\'`]')

# 额外的高价值密钥线索（补充 sensitive 的 PATTERNS）
EXTRA = {
    "Firebase URL": (r'https://[a-z0-9-]+\.firebaseio\.com', "MEDIUM"),
    "Google OAuth": (r'[0-9]+-[a-z0-9]{32}\.apps\.googleusercontent\.com', "MEDIUM"),
    "Authorization Bearer": (r'(?i)bearer\s+[A-Za-z0-9\-._~+/]{20,}', "HIGH"),
    "Basic Auth": (r'(?i)basic\s+[A-Za-z0-9+/=]{16,}', "MEDIUM"),
    # A组扩充：云/支付/通信/AI/国内服务
    "阿里云 AccessKey": (r'LTAI[0-9A-Za-z]{12,}', "CRITICAL"),
    "腾讯云 SecretId": (r'AKID[0-9A-Za-z]{13,}', "CRITICAL"),
    "OpenAI Key": (r'sk-(?:proj-)?[A-Za-z0-9_\-]{32,}', "CRITICAL"),
    "Anthropic Key": (r'sk-ant-[A-Za-z0-9_\-]{24,}', "CRITICAL"),
    "HuggingFace Token": (r'hf_[A-Za-z0-9]{30,}', "HIGH"),
    "GitLab Token": (r'glpat-[0-9A-Za-z_\-]{20,}', "CRITICAL"),
    "npm Token": (r'npm_[0-9A-Za-z]{30,}', "HIGH"),
    "SendGrid Key": (r'SG\.[0-9A-Za-z_\-]{16,}\.[0-9A-Za-z_\-]{16,}', "CRITICAL"),
    "Mailgun Key": (r'key-[0-9a-f]{32}', "HIGH"),
    "Twilio Key": (r'SK[0-9a-f]{32}', "HIGH"),
    "Slack Webhook": (r'https://hooks\.slack\.com/services/T[0-9A-Z/]{10,}', "HIGH"),
    "Discord Webhook": (r'https://discord(?:app)?\.com/api/webhooks/\d+/[\w\-]+', "HIGH"),
    "Telegram Bot Token": (r'\b\d{8,10}:AA[0-9A-Za-z_\-]{30,}', "CRITICAL"),
    "Stripe Publishable Key": (r'pk_live_[0-9a-zA-Z]{16,}', "LOW"),
    "Mapbox Token": (r'[ps]k\.eyJ[0-9A-Za-z._\-]{20,}', "MEDIUM"),
    "Sentry DSN": (r'https://[0-9a-f]{32}@[a-z0-9.\-]*sentry\.io/\d+', "MEDIUM"),
    "GCP Service Account": (r'"type"\s*:\s*"service_account"', "CRITICAL"),
    "GCP Private Key Id": (r'"private_key_id"\s*:\s*"[0-9a-f]{40}"', "HIGH"),
    "Azure Storage Conn": (r'DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[^;\s"\']+', "CRITICAL"),
    "Supabase Service Role": (r'(?i)service_role["\']?\s*[:=]\s*["\']eyJ[0-9A-Za-z._\-]{20,}', "CRITICAL"),
    "微信 AppSecret": (r'(?i)(?:appsecret|app_secret|secret)\s*[:=]\s*["\'][0-9a-f]{32}["\']', "HIGH"),
    "S3 Bucket URL": (r'https://[a-z0-9.\-]+\.s3[.\-][a-z0-9\-]*\.amazonaws\.com[^\s"\'`]*', "LOW"),
    "内网地址": (r'https?://(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)(?::\d+)?(?:/[^\s"\'`]*)?', "MEDIUM"),
}

# 通用赋值挖掘：键名像密钥 + 值够长够「随机」。值捕获在第 2 组。
GENERIC_ASSIGN_RE = re.compile(
    r'''(?i)(api[_-]?key|apikey|secret[_-]?key|client[_-]?secret'''
    r'''|access[_-]?token|auth[_-]?token|private[_-]?key|encryption[_-]?key'''
    r'''|app[_-]?secret|master[_-]?key|signing[_-]?key)'''
    r'''\s*[:=]\s*["'`]([A-Za-z0-9_\-./+=]{16,128})["'`]''')

_PLACEHOLDER = re.compile(
    r'(?i)your|example|placeholder|xxxx|0000|123456|abcdef|changeme|'
    r'test|demo|sample|insert|replace|todo|<[^>]+>|\$\{|process\.env|'
    r'import\.meta|undefined|null|none|redacted|masked|\*\*\*')

MAX_JS = 25
MAX_HITS_PER_RULE = 5
_SENSITIVE_EP = ("admin", "internal", "debug", "upload", "auth", "login",
                 "token", "user", "order", "pay", "config", "private",
                 "manage", "console", "actuator", "graphql")


def _mask(s: str) -> str:
    """密钥证据脱敏：保留头尾便于人工确认，中间打码。"""
    s = (s or "")[:60]
    if len(s) > 12:
        return s[:6] + "…" + s[-4:]
    return s


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.search(value or "")) or len(set(value)) <= 3


def scan_js_text(body: str) -> list:
    """纯函数：扫描一段 JS 文本，返回 [{name, severity, evidence}]。

    evidence 已脱敏；同一规则多处命中逐条返回（去重，上限
    MAX_HITS_PER_RULE）。不发请求、不验证密钥。
    """
    body = body or ""
    hits, seen = [], set()

    def _add(name, sev, raw, strict_placeholder=True):
        key = (name, raw)
        # 结构化规则（AKIA/LTAI/sk- 等前缀+定长）本身已足够特异，
        # 只拦最明显的占位符；通用赋值才用严格占位符+熵过滤，
        # 否则含 abcdef 片段的真密钥会被误杀。
        if strict_placeholder and _is_placeholder(raw):
            return
        if not strict_placeholder and re.search(
                r'(?i)your|example|xxxx', raw):
            return
        if key in seen:
            return
        if sum(1 for h in hits if h["name"] == name) >= MAX_HITS_PER_RULE:
            return
        seen.add(key)
        hits.append({"name": name, "severity": sev, "evidence": _mask(raw)})

    for name, (pat, sev) in {**PATTERNS, **EXTRA}.items():
        for m in re.finditer(pat, body):
            _add(name, sev, m.group(0), strict_placeholder=False)
    # 通用赋值：键名 + 高熵值（熵>=3.2 且含数字与字母，压低误报）
    for m in GENERIC_ASSIGN_RE.finditer(body):
        key_name, value = m.group(1), m.group(2)
        if _is_placeholder(value):
            continue
        if _entropy(value) < 3.2:
            continue
        if not (any(c.isdigit() for c in value)
                and any(c.isalpha() for c in value)):
            continue
        _add(f"硬编码密钥({key_name})", "HIGH", value)
    return hits


def extract_endpoints(body: str) -> list:
    """纯函数：提取接口/路径线索，敏感词优先排序。"""
    endpoints = set()
    for m in ENDPOINT_RE.finditer(body or ""):
        ep = m.group(1)
        if len(ep) > 4 and not ep.endswith(
                (".js", ".css", ".png", ".jpg", ".svg", ".gif", ".woff",
                 ".ico", ".map")):
            endpoints.add(ep)
    for m in CALL_URL_RE.finditer(body or ""):
        ep = m.group(1).strip()
        # 模板字面量占位归一：${id} -> {id}，便于阅读/去重
        ep = re.sub(r'\$\{[^}]+\}', '{param}', ep)
        if len(ep) > 2 and (ep.startswith(("/", "http"))
                            or "/api" in ep or ep.startswith("api/")):
            endpoints.add(ep)
    for m in WS_RE.finditer(body or ""):
        endpoints.add(m.group(1))
    def _rank(ep):
        low = ep.lower()
        return (0 if any(w in low for w in _SENSITIVE_EP) else 1, ep)
    return sorted(endpoints, key=_rank)


def extract_chunk_urls(body: str, base_url: str) -> list:
    """JS 里引用的同源 chunk/import/source map（供一层跟进）。"""
    urls = set()
    patterns = [
        r'''(?:import|require)\s*\(\s*["'`]([^"'`]+\.(?:js|mjs))["'`]''',
        r'''sourceMappingURL=([^\s"']+\.map)''',
        r'''["'`]([^"'`]*(?:chunk|vendor|bundle)[^"'`]*\.js)["'`]''',
    ]
    for pat in patterns:
        for m in re.finditer(pat, body or ""):
            full = urljoin(base_url, m.group(1))
            if urlparse(full).netloc == urlparse(base_url).netloc:
                urls.add(full.split("#")[0])
    return sorted(urls)


class JSSecretScanner(BaseScanner):
    name = "jssecrets"
    passive = True

    def run(self):
        log("INFO", "JavaScript 密钥/端点扫描...")
        r = self.baseline(self.target)
        if r is None:
            return
        html = r.text or ""
        # 内联脚本：已随基线拿到，零额外请求
        for i, code in enumerate(self._inline_scripts(html)):
            self._report(code, f"{self.target} (内联脚本#{i + 1})")
        js_urls = self._extract_js(html, r.url)
        if not js_urls:
            log("INFO", "  未发现外部 JS 文件")
            return
        log("INFO", f"  分析 {len(js_urls)} 个 JS 文件...")
        self.map(self._scan_js, js_urls)

    @staticmethod
    def _inline_scripts(html):
        out = []
        for m in re.finditer(r'<script(?![^>]+src=)[^>]*>(.*?)</script>',
                             html or "", re.I | re.S):
            code = m.group(1).strip()
            if len(code) >= 40:      # 太短的内联多为配置开关，跳过降噪
                out.append(code)
        return out[:10]

    def _extract_js(self, html, base):
        urls = set()
        for m in re.finditer(
                r'<(?:script[^>]+src|link[^>]+href)=["\']([^"\']+\.(?:js|mjs)(?:\?[^"\']*)?)["\']',
                html, re.I):
            full = urljoin(base, m.group(1))
            if urlparse(full).netloc == urlparse(self.target).netloc:
                urls.add(full.split("#")[0])
        cap = int(getattr(self.config, "max_endpoints", MAX_JS) or MAX_JS)
        return sorted(urls)[:cap] if cap > 0 else sorted(urls)

    def _scan_js(self, url, _depth=0):
        r = self.get(url)
        if r is None or not r.text:
            return None
        self._report(r.text, url)
        # 一层跟进 JS 引用的 chunk/source map（同源、上限 5 个）
        if _depth == 0 and not url.endswith(".map"):
            for chunk in extract_chunk_urls(r.text, url)[:5]:
                if chunk != url:
                    self._scan_js(chunk, _depth=1)
        return url

    def _report(self, body, url):
        for hit in scan_js_text(body):
            log("VULN", f"[JS密钥] {hit['name']} @ {url}")
            self.add("敏感信息泄露", hit["severity"],
                     f"JS 文件中疑似硬编码 {hit['name']}",
                     evidence=f"{hit['evidence']} @ {url}",
                     url=url.split(" ")[0], confidence="疑似",
                     tag=f"jssecret:{hit['name']}:{hit['evidence']}")
        endpoints = extract_endpoints(body)
        if endpoints:
            sample = ", ".join(endpoints[:12])
            self.add("信息泄露", "INFO",
                     f"JS 中发现 {len(endpoints)} 个接口/路径线索",
                     evidence=f"{sample} @ {url}",
                     url=url.split(" ")[0], confidence="信息")
