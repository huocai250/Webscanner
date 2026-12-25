"""
颜色输出与日志模块
Author: 火柴 | GitHub: huocai250
v4.0 : 增加文件日志、静默模式、线程安全输出
v12.1: 跨平台修复 —— Windows(cp936/GBK) 与 C locale 下的 UnicodeEncodeError、
       非 TTY 时的 ANSI 泄漏、Windows 控制台 VT 序列启用
"""
import os
import sys
import threading
from datetime import datetime

from core.version import __tool_version__


class Colors:
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    PURPLE = "\033[95m"
    MAGENTA = "\033[95m"
    CYAN   = "\033[96m"
    WHITE  = "\033[97m"
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"

    _enabled = True

    @classmethod
    def strip(cls, text: str) -> str:
        """移除字符串中的 ANSI 颜色码（用于文件日志）"""
        import re
        return re.sub(r"\033\[[0-9;]*m", "", text)


ICONS = {
    "INFO": f"{Colors.BLUE}[*]{Colors.RESET}",
    "VULN": f"{Colors.RED}[!]{Colors.RESET}",
    "OK":   f"{Colors.GREEN}[+]{Colors.RESET}",
    "WARN": f"{Colors.YELLOW}[-]{Colors.RESET}",
    "ERROR": f"{Colors.RED}[x]{Colors.RESET}",
    "SKIP": f"{Colors.DIM}[~]{Colors.RESET}",
}

# 日志级别过滤（数值越大越详细）
_LEVELS = {"ERROR": 0, "VULN": 0, "WARN": 1, "OK": 2, "INFO": 3, "SKIP": 3}

_print_lock = threading.Lock()
_log_file = None          # 文件句柄
_verbosity = 3            # 默认显示全部
_quiet = False            # 静默：仅错误/漏洞


# --------------------------------------------------------------------------
# 跨平台输出层
# --------------------------------------------------------------------------
def _streams():
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is not None:
            yield stream


def _isatty(stream) -> bool:
    try:
        return bool(stream.isatty())
    except Exception:
        return False


def _ensure_utf8() -> None:
    """让标准输出在任何编码环境下都不会因为字符集报错退出。

    两种情况分开处理：
      * 已重定向到管道/文件（非 TTY）：直接切 UTF-8，输出确定、下游可正常解析；
      * 仍是终端（TTY）：保留控制台原有编码（Windows cp936 中文能正常显示），
        只把 errors 改为 replace —— 于是 █/⚠ 这类字符退化成 '?'，
        而不是抛 UnicodeEncodeError 把整次扫描打断。
    """
    for stream in _streams():
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:      # Python < 3.7 或自定义流
            continue
        enc = (getattr(stream, "encoding", "") or "").lower()
        norm = enc.replace("-", "").replace("_", "")
        tty = _isatty(stream)
        try:
            if norm.startswith("utf8"):
                if not tty:
                    reconfigure(errors="replace")
            elif tty:
                reconfigure(errors="replace")
            else:
                reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _enable_windows_ansi() -> None:
    """Windows 10+ 控制台启用 VT 处理，让 ANSI 颜色生效；其它平台无操作。"""
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)          # STD_OUTPUT_HANDLE
        if handle in (None, 0, -1):
            return
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return
        kernel32.SetConsoleMode(handle, mode.value | 0x0004)   # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


def emit(text: str = "") -> None:
    """编码安全的打印：不因目标字符集缺字而抛异常。

    调用方负责加锁（log/raw 内部使用 _print_lock）。
    """
    try:
        print(text)
    except UnicodeEncodeError:
        enc = getattr(sys.stdout, "encoding", None) or "utf-8"
        try:
            print(text.encode(enc, "replace").decode(enc, "replace"))
        except Exception:
            pass
    except (BrokenPipeError, ValueError):
        pass


def configure(log_path: str | None = None, verbosity: int = 3, quiet: bool = False,
              no_color: bool = False):
    """初始化日志系统"""
    global _log_file, _verbosity, _quiet
    _verbosity = verbosity
    _quiet = quiet
    _ensure_utf8()
    if no_color or not any(_isatty(s) for s in _streams()):
        # 关闭颜色（重定向到文件/管道时，避免 ANSI 转义码污染日志）
        for attr in ("RED", "GREEN", "YELLOW", "BLUE", "PURPLE",
                     "CYAN", "WHITE", "RESET", "BOLD", "DIM"):
            setattr(Colors, attr, "")
        _rebuild_icons()
    else:
        _enable_windows_ansi()
    if log_path:
        _log_file = open(log_path, "a", encoding="utf-8")


def _rebuild_icons():
    ICONS.update({
        "INFO": f"{Colors.BLUE}[*]{Colors.RESET}",
        "VULN": f"{Colors.RED}[!]{Colors.RESET}",
        "OK":   f"{Colors.GREEN}[+]{Colors.RESET}",
        "WARN": f"{Colors.YELLOW}[-]{Colors.RESET}",
    "ERROR": f"{Colors.RED}[x]{Colors.RESET}",
        "SKIP": f"{Colors.DIM}[~]{Colors.RESET}",
    })


def close():
    global _log_file
    if _log_file:
        _log_file.close()
        _log_file = None


def log(level: str, msg: str):
    if _quiet and level not in ("ERROR", "VULN", "WARN"):
        return
    if _LEVELS.get(level, 3) > _verbosity:
        return
    ts = datetime.now().strftime("%H:%M:%S")
    icon = ICONS.get(level, "[?]")
    line = f"{Colors.DIM}[{ts}]{Colors.RESET} {icon} {msg}"
    with _print_lock:
        emit(line)
        if _log_file:
            _log_file.write(Colors.strip(f"[{ts}] [{level}] {msg}") + "\n")
            _log_file.flush()


def raw(msg: str = ""):
    """打印原始文本（不带时间戳/图标），仍受静默控制。"""
    if _quiet:
        return
    with _print_lock:
        emit(msg)
        if _log_file:
            _log_file.write(Colors.strip(msg) + "\n")


def _banner_stats() -> str:
    """模块/模板/规则计数（懒加载，避免 colors ← registry ← modules 的循环导入）。"""
    try:
        from core.registry import all_scanners
        mods = len(all_scanners())
    except Exception:                             # noqa: BLE001
        mods = 0
    try:
        import json
        import os
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "pocs", "index.json"), "r",
                  encoding="utf-8") as fh:
            data = json.load(fh)
        pocs = data.get("count") or len(data.get("templates") or data or [])
    except Exception:                             # noqa: BLE001
        pocs = 0
    if mods and pocs:
        return f"{mods} 检测模块 · {pocs} PoC"
    if mods:
        return f"{mods} 检测模块"
    return ""


def banner():
    if _quiet:
        return
    stats = _banner_stats()
    with _print_lock:
        emit(f"""{Colors.CYAN}{Colors.BOLD}
 ██╗    ██╗███████╗██████╗ ███████╗ ██████╗ █████╗ ███╗   ██╗
 ██║    ██║██╔════╝██╔══██╗██╔════╝██╔════╝██╔══██╗████╗  ██║
 ██║ █╗ ██║█████╗  ██████╔╝███████╗██║     ███████║██╔██╗ ██║
 ██║███╗██║██╔══╝  ██╔══██╗╚════██║██║     ██╔══██║██║╚██╗██║
 ╚███╔███╔╝███████╗██████╔╝███████║╚██████╗██║  ██║██║ ╚████║
  ╚══╝╚══╝ ╚══════╝╚═════╝ ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
{Colors.RESET}
  {Colors.BOLD}{__tool_version__}{Colors.RESET}  {Colors.DIM}({stats}){Colors.RESET}
  {Colors.DIM}Author : {Colors.CYAN}火柴{Colors.RESET}
  {Colors.DIM}GitHub : {Colors.CYAN}https://github.com/huocai250{Colors.RESET}
  {Colors.DIM}Warning: 仅供授权渗透测试与安全研究使用{Colors.RESET}
""")
