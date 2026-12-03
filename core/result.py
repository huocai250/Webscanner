"""
扫描结果收集与管理
Author: 火柴 | GitHub: huocai250
v4.0: 增加自动去重、风险评分、置信度字段
"""
import threading
from datetime import datetime
from typing import List, Dict, Optional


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
INFO_CATEGORIES = {
    "安全头缺失", "信息泄露", "信息收集", "Cookie 安全", "配置提示",
}

# 单类别在总分中的上限
PER_CATEGORY_CAP = 30


class Finding:
    def __init__(self, category: str, severity: str, detail: str,
                 evidence: str = "", url: str = "", confidence: str = "确认"):
        self.category = category
        self.severity = severity.upper()
        self.detail = detail
        self.evidence = evidence
        self.url = url
        self.confidence = confidence          # 确认 / 疑似 / 信息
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
        }


class ScanResult:
    SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

    def __init__(self, target: str):
        self.target = target
        self.start_time = datetime.now()
        self.end_time: Optional[datetime] = None
        self.findings: List[Finding] = []
        self._seen = set()
        self._tagged: Dict[str, str] = {}      # 语义标签 -> 已记录的最高等级
        self._lock = threading.Lock()
        self.request_count = 0                # 统计发出的请求数
        self.chains: List[Dict] = []          # 攻击链（v13）

    def add(self, category: str, severity: str, detail: str,
            evidence: str = "", url: str = "", confidence: str = "确认",
            tag: str | None = None) -> bool:
        """添加一条发现；重复项自动忽略。返回是否新增。

        tag 用于跨模块的语义级去重：多个模块检测「同一个头缺失」时，
        detail 文案不同但 tag 相同，低等级重复项会被丢弃，避免三重复报。
        """
        finding = Finding(category, severity, detail, evidence, url, confidence)
        with self._lock:
            key = finding.key()
            if key in self._seen:
                return False
            if tag:
                prev_sev = self._tagged.get(tag)
                if prev_sev is not None and \
                        SEVERITY_WEIGHT.get(finding.severity, 0) <= \
                        SEVERITY_WEIGHT.get(prev_sev, 0):
                    return False
                self._tagged[tag] = finding.severity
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
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        items = [f for f in self.findings if f.severity == severity]
        return sorted(items, key=lambda f: (f.category, f.url))

    def risk_score(self) -> int:
        """0–100 的综合风险评分（置信度折算 + 类别封顶 + 配置类打折）。"""
        per_cat: Dict[str, float] = {}
        for f in self.findings:
            weight = SEVERITY_WEIGHT.get(f.severity, 0)
            if weight <= 0:
                continue
            weight *= CONFIDENCE_FACTOR.get(f.confidence, 1.0)
            per_cat[f.category] = per_cat.get(f.category, 0.0) + weight

        total = 0.0
        for cat, score in per_cat.items():
            score = min(score, PER_CATEGORY_CAP)
            if cat in INFO_CATEGORIES:
                score *= INFO_CATEGORY_FACTOR
            total += score
        return int(min(100, round(total)))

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
