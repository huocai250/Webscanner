"""
CORS 配置错误检测模块
Author: 火柴 | GitHub: huocai250
v4.0 : 适配新基类
v12.1: 修复两处判定缺陷
  1) `acao == origin` 分支在 `acao == "null"` 之前 return，
     导致「反射 null Origin」这条 MEDIUM 永远走不到（死代码）；
  2) 原来第一个 Origin 命中就 return，可能漏掉后续更严重的组合
     （例如 evil.example 无凭据 MEDIUM，attacker.example 带凭据 HIGH）。
     现在收集全部观测，取最高等级上报一次。
"""
from core.scanner import BaseScanner
from core.colors import log

TEST_ORIGINS = [
    "https://evil.example",
    "null",
    "https://attacker.example",
]

_SEV_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


class CORSScanner(BaseScanner):
    name = "cors"
    passive = True

    def run(self):
        log("INFO", "CORS 配置检测...")
        if getattr(self.config, "passive", False):
            # evil Origin 是主动探针；被动只看基线响应自带的
            # ACAO（通配符/null 无需探针即可确认）
            self._passive_baseline()
            return
        best = None
        for origin in TEST_ORIGINS:
            r = self.get(self.target, headers={"Origin": origin})
            if r is None:
                continue
            acao = (r.headers.get("Access-Control-Allow-Origin") or "").strip()
            acac = (r.headers.get("Access-Control-Allow-Credentials") or "").strip()
            hit = self._judge(origin, acao, acac)
            if hit is None:
                continue
            log(hit["log_level"], hit["log_msg"])
            if best is None or _SEV_RANK.get(hit["severity"], 0) > _SEV_RANK.get(best["severity"], 0):
                best = hit
            if best["severity"] in ("HIGH", "CRITICAL"):
                break          # 已是最严重后果

        if best:
            self.add("CORS", best["severity"], best["detail"],
                     evidence=best["evidence"], url=self.target,
                     confidence=best["confidence"])

    def _passive_baseline(self):
        r = self.baseline(self.target)
        if r is None:
            return
        acao = (r.headers.get("Access-Control-Allow-Origin") or "").strip()
        acac = (r.headers.get("Access-Control-Allow-Credentials")
                or "").strip()
        if acao == "*" and acac.lower() != "true":
            self.add("CORS", "LOW",
                     "CORS 使用通配符 (*)，任意域可跨域读取（无凭据）",
                     evidence=f"基线 ACAO: * | ACAC: {acac}",
                     url=self.target, confidence="确认")
        elif acao.lower() == "null":
            self.add("CORS", "MEDIUM",
                     "CORS 允许 null Origin，可被沙箱 iframe / data: 文档利用",
                     evidence=f"基线 ACAO: null | ACAC: {acac}",
                     url=self.target, confidence="确认")

    def _judge(self, origin, acao, acac):
        """返回一次观测的判定结果；无问题返回 None。"""
        if not acao:
            return None
        creds = acac.lower() == "true"
        origin_is_null = origin.lower() == "null"
        echoes = acao.lower() == origin.lower()

        if echoes and creds:
            return {
                "severity": "HIGH",
                "detail": ("CORS 配置错误：反射任意 Origin 且允许携带凭据，"
                           "任意站点可跨域读取登录态数据"),
                "evidence": f"Origin: {origin} | ACAO: {acao} | ACAC: {acac}",
                "confidence": "确认",
                "log_level": "VULN",
                "log_msg": "[CORS] 反射 Origin + Credentials=true → 高危！",
            }

        if acao == "*" and not creds:
            return {
                "severity": "LOW",
                "detail": "CORS 使用通配符 (*)，任意域可跨域读取（无凭据）",
                "evidence": f"Origin: {origin} | ACAO: * | ACAC: {acac}",
                "confidence": "确认",
                "log_level": "WARN",
                "log_msg": "CORS 配置: Access-Control-Allow-Origin: * (通配符)",
            }

        if origin_is_null and (echoes or acao == "null"):
            return {
                "severity": "MEDIUM",
                "detail": "CORS 允许 null Origin，可被沙箱 iframe / data: 文档利用",
                "evidence": f"Origin: null | ACAO: {acao} | ACAC: {acac}",
                "confidence": "确认",
                "log_level": "WARN",
                "log_msg": "CORS 允许 null Origin（沙箱 iframe 可利用）",
            }

        if echoes:
            return {
                "severity": "MEDIUM",
                "detail": "CORS 反射任意 Origin（未开凭据，仍可跨域读取公开数据）",
                "evidence": f"Origin: {origin} | ACAO: {acao} | ACAC: {acac}",
                "confidence": "确认",
                "log_level": "WARN",
                "log_msg": f"CORS 反射了请求 Origin: {origin}",
            }

        return None
