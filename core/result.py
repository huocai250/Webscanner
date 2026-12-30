"""
扫描结果收集与管理
Author: 火柴 | GitHub: huocai250
v4.0: 增加自动去重、风险评分、置信度字段
"""
import re
import threading
from datetime import datetime
from typing import Dict, List, Optional

from core.categories import INFO_CATEGORIES as _INFO_CATEGORIES
from core.categories import normalize as _normalize
from core.severity import rank as _sev_rank, floor_of as _floor_of


# 各等级用于风险评分的权重
#
# v12.1 重新标定：原权重（40/20/8/2）叠加线性求和，导致任意 2 个 HIGH
# （或 3 个 MEDIUM）就把分数顶到 100，评分完全失去区分度。
# 现改为「先按置信度折算，再按类别封顶，最后求和」：
#   - CRITICAL 25 / HIGH 12 / MEDIUM 4 / LOW 1
#   - 单个类别最多贡献 PER_CATEGORY_CAP，防止一个模块刷爆总分
#   - 纯配置类类别（安全头缺失/信息泄露等）整体再乘 INFO_CATEGORY_FACTOR
SEVERITY_WEIGHT = {
    "CRITICAL": 25,
    "HIGH": 12,
    "MEDIUM": 4,
    "LOW": 1,
    "INFO": 0,
}

# 置信度系数：疑似项减半计分，纯信息项不计分
CONFIDENCE_FACTOR = {
    "确认": 1.0,
    "疑似": 0.5,
    "信息": 0.0,
}

# 配置类/提示类类别：噪声大、单点危害低，整体打折
INFO_CATEGORY_FACTOR = 0.25
# v14: 分类唯一事实来源在 core/categories.py
INFO_CATEGORIES = set(_INFO_CATEGORIES)

# 单类别在总分中的上限
PER_CATEGORY_CAP = 30

CONFIDENCE_RANK = {"信息": 0, "疑似": 1, "确认": 2}

# 置信度推断关键词（清单 3）：强确认信号优先于疑似信号；
# 疑似信号优先于「evidence 里有状态码」——版本/指纹类即使响应
# 200 也只是单签名命中，不能当确认。
_CONFIRM_KEYWORDS = ("回连", "oob", "双轮", "复现", "已验证", "确认")
_SUSPECT_KEYWORDS = ("版本", "指纹", "签名", "banner", "疑似", "可能",
                     "推断", "待确认", "未确认", "version",
                     "fingerprint", "signature", "suspected", "possibly")
_EVIDENCE_KEYWORDS = ("状态码", "响应", "回显", "response", "status",
                      "sql syntax", "syntax error", "exception", "traceback",
                      "报错信息", "错误信息")
_STATUS_CODE = re.compile(r"\b[1-5]\d\d\b|http/\d", re.IGNORECASE)


def infer_confidence(category: str = "", detail: str = "",
                     evidence: str = "", severity: str | None = None) -> str:
    """未显式传 confidence 时按证据推断（保守：默认疑似）。

    - INFO 等级 -> 信息；
    - 含回连/OOB/双轮/复现/已验证/确认 -> 确认（待确认/未确认不算）；
    - 含版本/指纹/签名/banner/疑似/可能/推断 -> 疑似（单签名）；
    - evidence 非空且含具体响应证据（状态码/响应/回显）-> 确认；
    - 其余 -> 疑似。
    """
    if severity and str(severity).upper() == "INFO":
        return "信息"
    text = " ".join(str(x or "") for x in (category, detail, evidence)).lower()
    # 「待确认/未确认」含「确认」子串，先摘掉再判强确认
    confirm_text = text
    for phrase in ("待确认", "未确认", "无法确认", "不能确认", "尚未确认"):
        confirm_text = confirm_text.replace(phrase, "")
    if any(k in confirm_text for k in _CONFIRM_KEYWORDS):
        return "确认"
    if any(k in text for k in _SUSPECT_KEYWORDS):
        return "疑似"
    ev = str(evidence or "")
    if ev.strip() and (any(k in ev.lower() for k in _EVIDENCE_KEYWORDS)
                       or _STATUS_CODE.search(ev)):
        return "确认"
    return "疑似"


class Finding:
    def __init__(self, category: str, severity: str, detail: str,
                 evidence: str = "", url: str = "",
                 confidence: str | None = None,
                 http_request: str = "", http_response: str = "",
                 tag: str | None = None):
        self.category = _normalize(category)
        self.severity = severity.upper()
        self.detail = detail
        self.evidence = evidence
        self.url = url
        # 确认 / 疑似 / 信息；None（未显式传入）时按证据推断
        self.confidence = confidence or infer_confidence(
            self.category, detail, evidence, severity)
        self.tag = tag
        # v14.2：触发该发现的原始请求/响应（可直接贴进 Repeater 复现）
        self.http_request = http_request or ""
        self.http_response = http_response or ""
        self.time = datetime.now().isoformat()

    def key(self):
        """用于去重的唯一键。"""
        return (self.category, self.severity, self.detail, self.url)

    def to_dict(self) -> Dict:
        return {
            "category": self.category,
            "severity": self.severity,
            "confidence": self.confidence,
            "detail": self.detail,
            "evidence": self.evidence,
            "url": self.url,
            "time": self.time,
            "http": {
                "request": self.http_request,
                "response": self.http_response,
            } if (self.http_request or self.http_response) else None,
        }


class ScanResult:
    SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

    def __init__(self, target: str, min_severity: str = "INFO"):
        self.target = target
        # v14.2：入库门槛，低于该等级的发现直接丢弃（--min-severity）
        self.min_severity = _floor_of(min_severity)
        self.suppressed = 0                   # 被门槛过滤掉的条数
        self.start_time = datetime.now()
        self.end_time: Optional[datetime] = None
        self.findings: List[Finding] = []
        self._seen = set()
        self._tagged: Dict[str, str] = {}      # 语义标签 -> 已记录的最高等级
        self._tagged_findings: Dict[str, Finding] = {}  # 标签 -> 该等级的发现
        self.false_positive_audit: list = []   # 误报套用审计（core.false_positive 写）
        self._lock = threading.Lock()
        self.request_count = 0                # 统计发出的请求数
        self.chains: List[Dict] = []          # 攻击链（v13）
        self.error: Optional[str] = None      # 批量扫描单目标失败原因
        self.discovered_subdomains: List[str] = []  # 存活子域（递归扫描输入）

    def add(self, category: str, severity: str, detail: str,
            evidence: str = "", url: str = "",
            confidence: str | None = None,
            tag: str | None = None, http_request: str = "",
            http_response: str = "") -> bool:
        """添加一条发现；重复项自动忽略。返回是否新增。

        tag 用于跨模块的语义级去重：多个模块检测「同一个头缺失」时，
        detail 文案不同但 tag 相同，低等级重复项会被丢弃，避免三重复报。
        低于 ``min_severity`` 的发现不进入结果（v14.2 降噪）。
        """
        if _sev_rank(severity) < _sev_rank(self.min_severity):
            with self._lock:
                self.suppressed += 1
            return False
        finding = Finding(category, severity, detail, evidence, url, confidence,
                          http_request, http_response, tag=tag)
        with self._lock:
            key = finding.key()
            if key in self._seen:
                return False
            if tag:
                prev = self._tagged_findings.get(tag)
                prev_sev = self._tagged.get(tag)
                if prev is not None and (prev_sev is None or
                        SEVERITY_WEIGHT.get(prev.severity, 0) >
                        SEVERITY_WEIGHT.get(prev_sev, 0)):
                    prev_sev = prev.severity
                if prev_sev is not None and \
                        SEVERITY_WEIGHT.get(finding.severity, 0) <= \
                        SEVERITY_WEIGHT.get(prev_sev, 0):
                    return False
                # 低等级先入、高等级后入：移除旧低等级，只留最高
                # （旧 key 留在 _seen 里，防同一条低等级被重新加回）
                if prev is not None and prev in self.findings:
                    self.findings.remove(prev)
                self._tagged[tag] = finding.severity
                self._tagged_findings[tag] = finding
            self._seen.add(key)
            self.findings.append(finding)
        return True

    def incr_requests(self, n: int = 1):
        with self._lock:
            self.request_count += n

    def add_chain(self, name: str, severity: str, steps: List[str],
                  evidence: str = "", findings: int = 0) -> bool:
        """登记一条攻击链（同名只保留一次）。"""
        with self._lock:
            if any(c.get("name") == name for c in self.chains):
                return False
            self.chains.append({
                "name": name, "severity": severity.upper(), "steps": list(steps),
                "evidence": evidence, "findings": findings,
            })
        return True

    def finish(self):
        self.end_time = datetime.now()

    def summary(self) -> Dict[str, int]:
        counts = {s: 0 for s in self.SEVERITY_ORDER}
        for f in self.findings:
            if f.severity in counts:
                counts[f.severity] += 1
        return counts

    def by_severity(self, severity: str) -> List[Finding]:
        items = [f for f in self.findings if f.severity == severity]
        return sorted(items, key=lambda f: (f.category, f.url))

    def risk_score(self) -> int:
        """0–100 的综合风险评分（聚合去重 + 置信度折算 + 类别封顶 + 配置类打折）。"""
        per_cat: Dict[str, float] = {}
        for g in self.aggregated():
            weight = SEVERITY_WEIGHT.get(g["severity"], 0)
            if weight <= 0:
                continue
            weight *= CONFIDENCE_FACTOR.get(g["confidence"], 1.0)
            cat = g["category"]
            per_cat[cat] = per_cat.get(cat, 0.0) + weight

        total = 0.0
        for cat, score in per_cat.items():
            score = min(score, PER_CATEGORY_CAP)
            if cat in INFO_CATEGORIES:
                score *= INFO_CATEGORY_FACTOR
            total += score
        return int(min(100, round(total)))

    def aggregated(self) -> List[Dict]:
        """按（分类, 等级, 描述）聚合，附带命中 URL 列表。

        目录枚举扫出 30 个备份文件、模块跨 URL 命中的同一类漏洞，
        在原始 findings 里各占一条；报告与评分都该看聚合视角。
        """
        groups: Dict[tuple, Dict] = {}
        for f in self.findings:
            key = (f.category, f.severity, f.detail)
            g = groups.get(key)
            if g is None:
                groups[key] = {
                    "category": f.category, "severity": f.severity,
                    "detail": f.detail, "evidence": f.evidence,
                    "confidence": f.confidence,
                    "urls": [f.url] if f.url else [],
                    "count": 1,
                    # 聚合视图保留第一条命中的报文，报告里点开即可复现
                    "http_request": f.http_request,
                    "http_response": f.http_response,
                }
            else:
                g["count"] += 1
                if f.url and f.url not in g["urls"]:
                    g["urls"].append(f.url)
                # 聚合置信度取最高（确认>疑似>信息），evidence/http
                # 跟随最高置信那条；同级时首条证据为空才补
                if CONFIDENCE_RANK.get(f.confidence, 0) > \
                        CONFIDENCE_RANK.get(g["confidence"], 0):
                    g["confidence"] = f.confidence
                    g["evidence"] = f.evidence
                    g["http_request"] = f.http_request
                    g["http_response"] = f.http_response
                elif not g["evidence"] and f.evidence:
                    g["evidence"] = f.evidence
                    if not g["http_request"]:
                        g["http_request"] = f.http_request
                        g["http_response"] = f.http_response
        order = {s: i for i, s in enumerate(self.SEVERITY_ORDER)}
        return sorted(groups.values(),
                      key=lambda g: (order.get(g["severity"], 9),
                                     g["category"], g["detail"]))

    def merge(self, other: "ScanResult") -> None:
        """把另一个结果并入当前对象（GUI 多目标顺序扫描用）。"""
        if other is None:
            return
        with self._lock:
            for f in other.findings:
                if f.key() in self._seen:
                    continue
                tag = getattr(f, "tag", None)
                if tag:
                    prev = self._tagged_findings.get(tag)
                    prev_sev = self._tagged.get(tag)
                    if prev is not None and (prev_sev is None or
                            SEVERITY_WEIGHT.get(prev.severity, 0) >
                            SEVERITY_WEIGHT.get(prev_sev, 0)):
                        prev_sev = prev.severity
                    if prev_sev is not None and \
                            SEVERITY_WEIGHT.get(f.severity, 0) <= \
                            SEVERITY_WEIGHT.get(prev_sev, 0):
                        continue
                    if prev is not None and prev in self.findings:
                        self.findings.remove(prev)
                    self._tagged[tag] = f.severity
                    self._tagged_findings[tag] = f
                self._seen.add(f.key())
                self.findings.append(f)
            # 同步 tagged：对方标签的最高等级即使其发现已被去重/
            # 抑制，也要带过来，防 merge 后同 tag 低等级重新入账
            for tag, sev in (getattr(other, "_tagged", {}) or {}).items():
                cur = self._tagged.get(tag)
                if cur is None or SEVERITY_WEIGHT.get(sev, 0) > \
                        SEVERITY_WEIGHT.get(cur, 0):
                    self._tagged[tag] = sev
                    other_f = (getattr(other, "_tagged_findings", {})
                               or {}).get(tag)
                    if other_f is not None and other_f in self.findings:
                        self._tagged_findings[tag] = other_f
            audit = getattr(other, "false_positive_audit", None)
            if audit:
                self.false_positive_audit.extend(audit)
        self.request_count += getattr(other, "request_count", 0)
        self.suppressed += getattr(other, "suppressed", 0)
        for chain in getattr(other, "chains", []) or []:
            self.add_chain(chain.get("name", ""), chain.get("severity", "INFO"),
                           chain.get("steps", []), chain.get("evidence", ""),
                           chain.get("findings", 0))
        store = getattr(other, "store", None)
        if store is not None and not getattr(self, "store", None):
            self.store = store
        return self

    def risk_grade(self) -> str:
        score = self.risk_score()
        has_critical = any(
            f.severity == "CRITICAL" and f.confidence != "信息"
            for f in self.findings)
        if score >= 60 or (has_critical and score >= 40):
            return "严重"
        if score >= 30:
            return "高危"
        if score >= 10:
            return "中危"
        if score > 0:
            return "低危"
        return "良好"

    def elapsed(self) -> str:
        end = self.end_time or datetime.now()
        delta = end - self.start_time
        return f"{delta.total_seconds():.1f}s"


__all__ = ["Finding", "ScanResult", "infer_confidence", "CONFIDENCE_RANK",
           "CONFIDENCE_FACTOR", "SEVERITY_WEIGHT", "INFO_CATEGORIES",
           "INFO_CATEGORY_FACTOR", "PER_CATEGORY_CAP"]
