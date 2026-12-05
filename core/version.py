"""
版本与全局常量（单一来源）
Author: 火柴 | GitHub: huocai250

所有需要显示版本号的地方（banner、报告 meta、HTML 标题、--version）
统一从这里读取，避免出现 v4.0 / v12.0 / 12.0.1 三个版本号并存的历史问题。
"""
__all__ = [
    "__version__", "__tool__", "__tool_version__",
    "DEFAULT_CANARY", "PLACEHOLDER_CANARIES", "canary_usable",
]

__version__ = "14.3.0"
__tool__ = "WebVulnScanner"
__tool_version__ = f"{__tool__} v{__version__}"

# OOB（带外）探测用的默认 canary：这是占位符，不指向任何真实 collaborator，
# 因此使用它的模板（Log4Shell / SSRF 外带等）无法观测回连，必须替换。
DEFAULT_CANARY = "oob.canary.example"

PLACEHOLDER_CANARIES = {
    "",
    "oob.canary.example",
    "canary.example",
    "example.com",
    "localhost",
}

# RFC 2606 / RFC 6761 保留后缀：永远不可能被我们控制
_RESERVED_SUFFIXES = (".example", ".invalid", ".test", ".localhost",
                      ".local", ".example.com", ".example.net", ".example.org")


def canary_usable(canary) -> bool:
    """判断 canary 是否是「真实可控域名」（占位符/保留域一律视为不可用）。

    只有可控域名才能被 collaborator/DNSLog 观测到回连，否则 OOB 检测纯属空跑。
    """
    c = str(canary or "").strip().lower().rstrip(".")
    if not c or c in PLACEHOLDER_CANARIES:
        return False
    if "." not in c:
        return False
    if any(c.endswith(s) for s in _RESERVED_SUFFIXES):
        return False
    return True
