"""
GUI 主题常量与纯函数助手（自 gui/app.py 拆分，行为不变）
Author: 火柴 | GitHub: huocai250
"""
import os
import re
import subprocess
import sys

from core.result import ScanResult


APP_TITLE = "WebVulnScanner v14.3 — 图形界面"
# 严重级门槛：界面显示中文，配置里用英文键
SEV_LABELS = [("低危（全量）", "low"), ("中危及以上", "medium"),
              ("高危及以上", "high"), ("仅严重", "critical")]
_SEV_KEY = {label: key for label, key in SEV_LABELS}
_SEV_LABEL = {key: label for label, key in SEV_LABELS}
MIN_WIDTH = 1180
MIN_HEIGHT = 780
LEFT_PANEL_WIDTH = 358

# 配色（浅色主题：白卡片 + 淡蓝灰底 + 单点强调色）
C_BG = "#eef1f7"          # 窗口底色
C_CARD = "#ffffff"        # 卡片
C_BORDER = "#dde3ee"      # 描边
C_TEXT = "#1f2937"        # 主文字
C_MUTED = "#6b7280"       # 次要文字
C_ACCENT = "#2f6fdb"      # 强调色
C_ACCENT_DK = "#245aae"
C_HEADER = "#1b2436"      # 顶部深色条
C_HEADER_SUB = "#9fb0cc"
C_SOFT = "#f5f8fd"        # 输入/次级底色
MAX_LOG_LINES = 5000

# 等级配色（前景 + 行底色）：CRITICAL 红 / HIGH 橙 / MEDIUM 黄 / LOW 蓝 / INFO 灰
SEVERITY_STYLE = {
    "CRITICAL": ("#c62828", "#fdecea"),
    "HIGH": ("#d35400", "#fff3e0"),
    "MEDIUM": ("#9a7d00", "#fffbe6"),
    "LOW": ("#1565c0", "#e9f1fb"),
    "INFO": ("#6b7280", "#f4f5f7"),
}

GRADE_COLOR = {
    "严重": "#c62828", "高危": "#d35400", "中危": "#9a7d00",
    "低危": "#1565c0", "良好": "#2e7d32",
}


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------


def _to_int(value, default, low, high=None):
    """把输入框内容转成区间内的整数，非法输入回落到默认值；high=None 无上限。"""
    try:
        v = int(str(value).strip())
        return max(low, v) if high is None else max(low, min(v, high))
    except (TypeError, ValueError):
        return default


def _to_float(value, default, low, high):
    try:
        return max(low, min(float(str(value).strip()), high))
    except (TypeError, ValueError):
        return default


def _split_list(text):
    """把 "cve, rce；panel" 拆成列表（兼容中文逗号/分号/空格）。"""
    return [p for p in re.split(r"[,，;；\s]+", str(text or "").strip()) if p]


def _severity_order():
    return {s: i for i, s in enumerate(ScanResult.SEVERITY_ORDER)}


def _open_folder(path):
    """跨平台打开目录（Windows: startfile / macOS: open / Linux: xdg-open）。"""
    if os.name == "nt":
        os.startfile(path)                      # noqa: S606 - 本地目录
    elif sys.platform == "darwin":
        subprocess.Popen(["open", path])
    else:
        subprocess.Popen(["xdg-open", path])
