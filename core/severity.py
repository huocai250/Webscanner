"""严重级别工具：把「只关心中高危」变成可执行的过滤规则。

两个层面：
- **模块级**：某些模块天生只能产出低危/信息（安全头缺失、信息泄露、HPP 提示），
  在 `--min-severity medium` 下直接不跑，省下的请求预算留给注入类检测。
- **发现级**：跑了的模块偶尔也会吐 LOW/INFO（例如端口开放、CSP 宽松），
  入库前统一丢弃，报告与 GUI 都干净。

保留 `--min-severity low` 可回到「全量」语义，方便做合规基线扫描。
"""

from __future__ import annotations

RANKS = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
CLI_CHOICES = ("low", "medium", "high", "critical")

_LABEL = {"low": "低危", "medium": "中危", "high": "高危", "critical": "严重"}


def rank(severity) -> int:
    """把任意大小写/空值映射成 0-4，未知按 INFO 处理。"""
    return RANKS.get(str(severity or "").strip().upper(), 0)


def normalize(level) -> str:
    """'Medium' → 'MEDIUM'；非法值退回 MEDIUM（宁可多报，不静默丢弃）。"""
    text = str(level or "").strip().upper()
    return text if text in RANKS else "MEDIUM"


def floor_of(text) -> str:
    """CLI 取值（'medium'）→ 内部大写键。"""
    text = str(text or "medium").strip().upper()
    return text if text in RANKS else "MEDIUM"


def below(severity, floor) -> bool:
    """该发现是否低于门槛（低于则应丢弃）。"""
    return rank(severity) < rank(floor_of(floor))


def label(level) -> str:
    key = str(level or "medium").strip().lower()
    return _LABEL.get(key, key)


def describe(floor) -> str:
    """给人看的一句话，用在启动日志与报告抬头。"""
    f = floor_of(floor)
    if f == "INFO":
        return "全量输出（含信息级）"
    return f"仅保留 {label(f)} 及以上"


__all__ = ["RANKS", "CLI_CHOICES", "rank", "normalize", "floor_of", "below",
           "label", "describe"]
