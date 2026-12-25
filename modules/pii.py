"""
全站敏感数据(PII/密钥)深度扫描模块（被动）
Author: 火柴 | GitHub: huocai250

sensitive/jssecrets 主要看首页与 JS；本模块把密钥/PII 正则应用到**爬虫抓取到的
所有页面**响应上，覆盖更全。仅检测与报告，不外泄具体内容（证据做截断/脱敏）。
"""
import re
from core.scanner import BaseScanner
from core.colors import log
from modules.sensitive import PATTERNS

# PII 类特征只在 pii 模块里跑（sensitive 只留凭据类）。
# 用 get 取以免与 sensitive.PATTERNS 的裁剪互相牵制。
PII_PATTERNS = {
    "Email Address": (r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}', "LOW"),
    "Internal IP":   (r'\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|'
                      r'172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)\b', "MEDIUM"),
    "Phone (CN)":    (r'\b1[3-9]\d{9}\b', "LOW"),
    "Chinese ID Card": (r'\b\d{17}[\dXx]\b', "HIGH"),
    "Credit Card":   (r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|'
                      r'3[47][0-9]{13})\b', "CRITICAL"),
}

ALL_PATTERNS = dict(PII_PATTERNS)
ALL_PATTERNS.update(PATTERNS)

# 高价值且低误报的子集（全站扫描时避免 Email/IP 等高噪声项刷屏）
SCAN_KEYS = ["AWS Access Key", "AWS Secret Key", "Private Key", "Google API Key",
             "Stripe Key", "GitHub Token", "Slack Token", "JWT Token",
             "Database URL", "Chinese ID Card", "Credit Card", "Password in Source"]

MAX_PAGES = 40


class PIIScanner(BaseScanner):
    name = "pii"
    passive = True

    def run(self):
        log("INFO", "全站敏感数据(PII/密钥)深度扫描...")
        urls = self._pages()
        if not urls:
            return
        log("INFO", f"  扫描 {len(urls)} 个页面...")
        reported = set()
        results = self.map(lambda u: self._scan(u, reported), urls)
        hits = sum(len(r) for r in results if r)
        if not hits:
            log("INFO", "  未发现新的敏感数据")

    def _pages(self):
        urls = {self.target}
        for ip in self.ctx.injection_points:
            urls.add(ip["url"])
        cap = int(getattr(self.config, "max_endpoints", MAX_PAGES) or MAX_PAGES)
        return list(urls)[:cap] if cap > 0 else list(urls)

    def _scan(self, url, reported):
        r = self.probe_get(url)
        if r is None or not r.text:
            return []
        body = r.text
        found = []
        for name in SCAN_KEYS:
            pat, sev = ALL_PATTERNS[name]
            m = re.search(pat, body)
            if not m:
                continue
            # 去重：同类命中只报一次（避免全站刷屏）
            dedup_key = (name, m.group(0)[:12])
            if dedup_key in reported:
                continue
            reported.add(dedup_key)
            snippet = self._mask(m.group(0))
            log("VULN", f"[PII/密钥] {name} @ {url}")
            self.add("敏感信息泄露", sev,
                     f"页面响应中发现疑似 {name}",
                     evidence=f"{snippet} @ {url}", url=url, confidence="疑似")
            found.append(name)
        return found

    @staticmethod
    def _mask(s):
        s = s[:40]
        if len(s) > 12:
            return s[:6] + "…" + s[-4:]   # 证据脱敏
        return s
