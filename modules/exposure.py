"""
敏感路径暴露扫描模块（主动）
Author: 火柴 | GitHub: huocai250

对 core/data/exposures.py 中收录的数百个公开已知敏感路径做存在性检测，
采用「软 404 基线对比 + 内容签名」降低误报。仅检测暴露，不做利用。

v12.1 修复：不再只认 HTTP 200。
  401/403 说明「路径真实存在但被拦截」，本身就是暴露面（管理员路径、
  备份目录、`.svn`/`.git` 之类被规则挡住的入口），原来一律丢弃；
  现在降一级并标「疑似」，同时保留签名校验以避免 403 误报。
"""
from core.scanner import BaseScanner
from core.colors import log
from core.data.exposures import EXPOSURES

import re

CATEGORY_BY_SEV = {
    "CRITICAL": "敏感信息泄露", "HIGH": "敏感信息泄露",
    "MEDIUM": "文件暴露", "LOW": "信息泄露", "INFO": "信息泄露",
}

# 200 = 可直接读取；401/403 = 路径存在但受限（仍是暴露面）
EXISTS_STATUSES = (200, 401, 403)

_SEV_DOWN = {
    "CRITICAL": "HIGH", "HIGH": "MEDIUM", "MEDIUM": "LOW",
    "LOW": "LOW", "INFO": "INFO",
}


def _sig_hit(sig: str, body: str) -> bool:
    """签名匹配：`re:` 前缀按正则（多行）处理，其余按子串。

    只匹配响应正文 —— 早期把响应头也拼进搜索范围，导致 `.pgpass` 的
    `":"` 签名被 "Content-Type: text/html" 这类头命中，任何页面都报暴露。
    """
    if sig.startswith("re:"):
        try:
            return re.search(sig[3:], body, re.M) is not None
        except re.error:
            return False
    return sig in body


class ExposureScanner(BaseScanner):
    name = "exposure"
    passive = False   # 会对大量路径发起请求

    def run(self):
        log("INFO", f"敏感路径暴露扫描（{len(EXPOSURES)} 条，并发）...")
        self.calibrate_soft404()
        found = self.map(self._check, EXPOSURES)
        log("OK", f"暴露扫描完成，发现 {len(found)} 处暴露")

    def _check(self, entry):
        path, sev, signatures = entry
        r = self.probe_get(self.url(path))
        if r is None or r.status_code not in EXISTS_STATUSES:
            return None

        body = r.text or ""
        signature_hit = bool(signatures) and any(
            _sig_hit(sig, body) for sig in signatures)

        if signatures and not signature_hit:
            return None                       # 有签名却对不上，说明不是目标文件
        if r.status_code == 200:
            # 与软 404 样本几乎一致 → 无论签名是否命中都不是真实文件
            if self.is_soft404(r):
                return None
            if not signatures and not body.strip():
                return None                   # 空 200：多为占位响应

        if r.status_code in (401, 403):
            sev = _SEV_DOWN.get(sev, sev)
            confidence = "疑似"
            what = "存在但受访问控制"
        else:
            confidence = "确认" if signature_hit else "疑似"
            what = "可访问"

        log("VULN" if sev in ("CRITICAL", "HIGH") else "WARN",
            f"[暴露] {path} ({r.status_code} {what})")
        self.add(CATEGORY_BY_SEV.get(sev, "信息泄露"), sev,
                 f"敏感路径暴露: /{path}（{what}）",
                 evidence=f"HTTP {r.status_code} @ /{path}",
                 url=r.url, confidence=confidence)
        return path
