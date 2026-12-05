"""
WebVulnScanner 图形界面（Tkinter 纯标准库实现）
Author: 火柴 | GitHub: huocai250

设计原则：
  * 只做「界面 + 线程调度」，扫描逻辑全部复用 core.engine.run_scan；
  * 报告导出全部复用 utils.report，不新增/修改任何既有模块的行为；
  * 不依赖 Flask、不引入任何第三方库、不输出 ANSI 颜色码。

线程模型：
  扫描在后台守护线程中执行，子线程绝不直接操作控件；
  所有 UI 更新先投递到线程安全队列，再由主线程定时泵取出执行
  （子线程从不直接调用 Tk，避免 Tcl 跨线程死锁）。
  停止扫描 = 置 self._stop（threading.Event），并在 progress 回调里抛
  KeyboardInterrupt —— engine 已在主循环里捕获取消，会带着已有结果返回。

无显示环境（服务器 / 无 DISPLAY）：main() 捕获 tk.TclError，
打印中文提示后 sys.exit(2)。
"""
import copy
import io
import os
import queue
import re
import subprocess
import sys
import threading
import traceback
from datetime import datetime

import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk, filedialog, messagebox

# 允许 `py gui/app.py` 直接运行（从项目根导入 core / utils）
_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from core import colors
from core.config import ScanConfig
from core.engine import run_scan
from core.rawrequest import load_raw_request
from core.result import ScanResult
from utils import report as report_mod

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
def _to_int(value, default, low, high):
    """把输入框内容转成区间内的整数，非法输入回落到默认值。"""
    try:
        return max(low, min(int(str(value).strip()), high))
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


class _TextStream(io.TextIOBase):
    """把 stdout 重定向到日志 Text：主线程外写、按行投递到 UI 线程。

    engine / colors 的 log() 都写 stdout，重定向后日志能进 GUI，
    同时 messages 盒子与对话框仍可正常工作。
    """

    encoding = "utf-8"
    errors = "replace"

    def __init__(self, app):
        super().__init__()
        self._app = app
        self._buf = ""
        self._lock = threading.Lock()

    def writable(self):
        return True

    def isatty(self):
        return False

    def write(self, data):
        try:
            with self._lock:                       # 多线程同时打印时不串行
                self._buf += str(data)
                lines = []
                while "\n" in self._buf:
                    line, self._buf = self._buf.split("\n", 1)
                    lines.append(line)
            for line in lines:
                self._app._post(self._app._append_log, line)
        except Exception:                       # noqa: BLE001 - 日志绝不打断扫描
            pass
        return len(data) if data else 0

    def flush(self):
        pass



class Toggle(tk.Frame):
    """自绘勾选框：圆角方块 + 白勾，全平台同一套像素。

    为什么不用 ttk.Checkbutton：Tk 9 的 clam 主题把指示器画成「叉」，
    Windows/Linux/macOS 三端表现还不一致。这里用 Canvas 自己画，
    选中是实心蓝底 + 白勾，未选中是描边空框，颜色/尺寸完全可控。

    用法与 Checkbutton 相同：传 text 与 tk.BooleanVar；外部改变变量
    会通过 trace 自动重绘，勾选后触发 command。
    """

    SIZE = 18
    BOX = 16

    def __init__(self, parent, text, variable, command=None,
                 bg=None, fg=None, accent=None):
        super().__init__(parent, bg=bg or C_CARD, highlightthickness=0, bd=0)
        self._var = variable
        self._command = command
        self._bg = bg or C_CARD
        self._fg = fg or C_TEXT
        self._accent = accent or C_ACCENT
        self._hover = False
        self._focus = False

        self.canvas = tk.Canvas(self, width=self.SIZE, height=self.SIZE,
                                bg=self._bg, highlightthickness=0, bd=0,
                                takefocus=1, cursor="hand2")
        self.canvas.grid(row=0, column=0, sticky="w")
        self.label = tk.Label(self, text=text, bg=self._bg, fg=self._fg,
                              anchor="w", justify="left", cursor="hand2",
                              font=(self._family(), 10))
        self.label.grid(row=0, column=1, sticky="w", padx=(8, 0))

        for w in (self.canvas, self.label):
            w.bind("<Button-1>", self._on_click)
            w.bind("<Enter>", self._on_enter)
            w.bind("<Leave>", self._on_leave)
        self.canvas.bind("<space>", self._on_key)
        self.canvas.bind("<Return>", self._on_key)
        self.canvas.bind("<FocusIn>", self._on_focus_in)
        self.canvas.bind("<FocusOut>", self._on_focus_out)

        self._trace_id = self._var.trace_add("write", lambda *_: self._redraw())
        self._redraw()

    # -- 字体：与全局 UI 字体保持一致
    def _family(self):
        try:
            return tkfont.nametofont("TkDefaultFont").actual("family")
        except tk.TclError:
            return "Microsoft YaHei UI" if os.name == "nt" else "DejaVu Sans"

    # -- 交互
    def _on_click(self, _event=None):
        self._var.set(not bool(self._var.get()))
        if self._command is not None:
            self._command()
        self.canvas.focus_set()
        return "break"

    def _on_key(self, _event=None):
        self._on_click()
        return "break"

    def _on_enter(self, _event=None):
        self._hover = True
        self._redraw()

    def _on_leave(self, _event=None):
        self._hover = False
        self._redraw()

    def _on_focus_in(self, _event=None):
        self._focus = True
        self._redraw()

    def _on_focus_out(self, _event=None):
        self._focus = False
        self._redraw()

    # -- 绘制
    def _redraw(self):
        on = bool(self._var.get())
        c = self.canvas
        c.delete("all")
        pad = (self.SIZE - self.BOX) // 2
        x0 = y0 = pad
        x1 = y1 = pad + self.BOX

        if on:
            fill = self._accent
            outline = self._accent if not self._hover else C_ACCENT_DK
        else:
            fill = "#ffffff"
            outline = C_ACCENT if self._hover else "#b9c4d6"

        # 圆角：四角小圆弧 + 两条矩形拼成，18px 下比 create_rectangle 柔和
        r = 3
        c.create_arc(x0, y0, x0 + 2 * r, y0 + 2 * r, start=90, extent=90,
                     fill=fill, outline=fill)
        c.create_arc(x1 - 2 * r, y0, x1, y0 + 2 * r, start=0, extent=90,
                     fill=fill, outline=fill)
        c.create_arc(x0, y1 - 2 * r, x0 + 2 * r, y1, start=180, extent=90,
                     fill=fill, outline=fill)
        c.create_arc(x1 - 2 * r, y1 - 2 * r, x1, y1, start=270, extent=90,
                     fill=fill, outline=fill)
        c.create_rectangle(x0 + r, y0, x1 - r, y1, fill=fill, outline=fill)
        c.create_rectangle(x0, y0 + r, x1, y1 - r, fill=fill, outline=fill)

        if on:
            # 白勾：三段折线，圆头圆角
            c.create_line(x0 + 4.2, y0 + 8.4,
                          x0 + 7.2, y0 + 11.4,
                          x1 - 3.8, y0 + 4.6,
                          fill="#ffffff", width=2.1,
                          capstyle="round", joinstyle="round")
        else:
            c.create_rectangle(x0 + 0.7, y0 + 0.7, x1 - 0.7, y1 - 0.7,
                               outline=outline, width=1.4)

        if self._focus:
            c.create_rectangle(x0 - 2, y0 - 2, x1 + 2, y1 + 2,
                               outline=C_ACCENT, dash=(2, 2))


# ---------------------------------------------------------------------------
# 主界面
# ---------------------------------------------------------------------------
class ScannerGUI:
    """WebVulnScanner 图形界面主窗口。"""

    def __init__(self, root, cfg_defaults=None):
        self.root = root
        self.cfg_defaults = cfg_defaults
        self._alive = True
        self._running = False
        self._stop = threading.Event()
        self._thread = None
        self._result = None
        self._findings = {}                     # treeview iid -> Finding
        self._after_ids = set()                 # 待执行的 after 投递 id，销毁前撤销
        self._report_dir = os.path.abspath("gui_reports")
        self._stdout_backup = sys.stdout

        # 关闭 ANSI 颜色（GUI 里不显示转义码），日志仍然照常输出
        try:
            colors.configure(no_color=True)
        except Exception:                       # noqa: BLE001
            pass

        self._init_vars()
        self._ui_queue = queue.Queue(maxsize=20000)
        self._pump_id = None
        self._build_ui()
        self._install_stdout()
        self._pump_ui()

        self.root.title(APP_TITLE)
        self.root.minsize(MIN_WIDTH, MIN_HEIGHT)
        self.root.geometry(f"{MIN_WIDTH + 100}x{MIN_HEIGHT + 80}")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._center_window()

    # ------------------------------------------------------------ 变量
    def _init_vars(self):
        base = self._base_config()
        self.target_var = tk.StringVar(value=getattr(base, "target", "") or "")
        self.threads_var = tk.StringVar(value=str(getattr(base, "threads", 10)))
        self.rate_var = tk.StringVar(value=str(getattr(base, "rate", 0) or 0))
        self.max_urls_var = tk.StringVar(value=str(getattr(base, "max_urls", 100)))
        self.timeout_var = tk.StringVar(value=str(getattr(base, "timeout", 10)))

        self.passive_var = tk.BooleanVar(value=bool(getattr(base, "passive", False)))
        self.exploit_var = tk.BooleanVar(value=bool(getattr(base, "exploit", True)))
        self.chains_var = tk.BooleanVar(value=bool(getattr(base, "chains", True)))
        self.poc_all_var = tk.BooleanVar(value=bool(getattr(base, "poc_all", False)))
        self.render_var = tk.BooleanVar(value=bool(getattr(base, "render", False)))

        self.auth_a_var = tk.StringVar(value=getattr(base, "auth_a", "") or "")
        self.auth_b_var = tk.StringVar(value=getattr(base, "auth_b", "") or "")
        tags = getattr(base, "poc_tags", None) or []
        self.poc_tags_var = tk.StringVar(value=",".join(str(t) for t in tags))

        self._targets = []
        seed = str(getattr(base, "target", "") or "").strip()
        if seed:
            self._targets = [seed]
        self.targets_var = tk.StringVar(value=self._targets_hint())

        base_sev = str(getattr(base, "min_severity", "medium") or "medium").lower()
        self.min_sev_var = tk.StringVar(value=_SEV_LABEL.get(base_sev, "中危及以上"))
        cookies = getattr(base, "cookies", None) or {}
        self.cookie_var = tk.StringVar(
            value="; ".join(f"{k}={v}" for k, v in cookies.items()))
        headers = getattr(base, "headers", None) or {}
        self.headers_var = tk.StringVar(
            value="; ".join(f"{k}: {v}" for k, v in headers.items()))

        self.concurrent_var = tk.BooleanVar(value=False)
        self.conc_var = tk.StringVar(value="3")

        self.summary_var = tk.StringVar(value="就绪：填写目标 URL 后点击「开始扫描」")
        self.progress_var = tk.StringVar(value="等待开始")
        self.progress_value = tk.DoubleVar(value=0.0)

    def _base_config(self):
        """把 cfg_defaults（dict / ScanConfig）转成一份可安全修改的副本。"""
        if isinstance(self.cfg_defaults, ScanConfig):
            try:
                return copy.deepcopy(self.cfg_defaults)
            except Exception:                   # noqa: BLE001
                return copy.copy(self.cfg_defaults)
        cfg = ScanConfig(target="")
        if isinstance(self.cfg_defaults, dict):
            for key, val in self.cfg_defaults.items():
                if hasattr(cfg, key):
                    setattr(cfg, key, val)
        return cfg

    # ------------------------------------------------------------ 界面
    def _pick_font(self):
        families = set(tkfont.families(self.root))
        for name in ("Microsoft YaHei UI", "Microsoft YaHei", "PingFang SC",
                     "Noto Sans CJK SC", "Source Han Sans SC",
                     "WenQuanYi Micro Hei", "Segoe UI"):
            if name in families:
                return name
        return "TkDefaultFont"

    def _build_ui(self):
        try:
            ttk.Style(self.root).theme_use("clam")
        except tk.TclError:
            pass
        self.font_family = self._pick_font()
        style = ttk.Style(self.root)
        fam = self.font_family

        try:
            self.root.configure(bg=C_BG)
        except tk.TclError:
            pass

        style.configure(".", font=(fam, 10), background=C_BG, foreground=C_TEXT)
        style.configure("TFrame", background=C_BG)
        style.configure("Card.TFrame", background=C_CARD, relief="flat")
        style.configure("Header.TFrame", background=C_HEADER)
        style.configure("TLabel", background=C_BG, foreground=C_TEXT)
        style.configure("Card.TLabel", background=C_CARD, foreground=C_TEXT)
        style.configure("Hint.TLabel", background=C_CARD, foreground=C_MUTED)
        style.configure("Section.TLabel", background=C_CARD, foreground=C_ACCENT,
                        font=(fam, 10, "bold"))
        style.configure("Title.TLabel", background=C_HEADER, foreground="#ffffff",
                        font=(fam, 16, "bold"))
        style.configure("Sub.TLabel", background=C_HEADER, foreground=C_HEADER_SUB,
                        font=(fam, 9))

        style.configure("TEntry", fieldbackground="#ffffff", bordercolor=C_BORDER,
                        lightcolor=C_BORDER, darkcolor=C_BORDER, padding=5)
        style.map("TEntry", bordercolor=[("focus", C_ACCENT)])
        style.configure("TCombobox", fieldbackground="#ffffff", padding=4,
                        bordercolor=C_BORDER, arrowsize=14)
        style.configure("TSpinbox", fieldbackground="#ffffff", padding=4,
                        bordercolor=C_BORDER, arrowsize=12)

        style.configure("TCheckbutton", background=C_CARD, foreground=C_TEXT,
                        focuscolor=C_CARD)
        style.map("TCheckbutton", background=[("active", C_CARD)],
                  foreground=[("disabled", C_MUTED)])
        style.configure("TRadiobutton", background=C_CARD)

        style.configure("TButton", padding=(10, 6), borderwidth=0,
                        background="#e9eef8", foreground=C_TEXT, focuscolor=C_CARD)
        style.map("TButton",
                  background=[("active", "#dde6f6"), ("disabled", "#f2f4f8")],
                  foreground=[("disabled", "#a7b0c0")])
        style.configure("Primary.TButton", background=C_ACCENT, foreground="#ffffff",
                        font=(fam, 10, "bold"), padding=(12, 8))
        style.map("Primary.TButton",
                  background=[("active", "#3b7ce8"), ("disabled", "#b9c8e2")],
                  foreground=[("disabled", "#ffffff")])
        style.configure("Danger.TButton", background="#fdeceb", foreground="#b3261e",
                        padding=(12, 8))
        style.map("Danger.TButton",
                  background=[("active", "#fbdcda"), ("disabled", "#f6f6f6")],
                  foreground=[("disabled", "#c9c9c9")])
        style.configure("Ghost.TButton", background="#f0f3fa", foreground=C_TEXT,
                        padding=(8, 5))
        style.map("Ghost.TButton", background=[("active", "#e4eaf6")])

        style.configure("TLabelframe", background=C_CARD, bordercolor=C_BORDER)
        style.configure("TLabelframe.Label", background=C_CARD, foreground=C_ACCENT,
                        font=(fam, 10, "bold"))
        style.configure("Card.TLabelframe", background=C_CARD,
                        bordercolor=C_BORDER, relief="solid", borderwidth=1)
        style.configure("Card.TLabelframe.Label", background=C_CARD,
                        foreground=C_ACCENT, font=(fam, 10, "bold"))

        style.configure("Treeview", rowheight=26, font=(fam, 10),
                        background="#ffffff", fieldbackground="#ffffff",
                        bordercolor=C_BORDER, borderwidth=0)
        style.configure("Treeview.Heading", font=(fam, 10, "bold"),
                        background="#eef2f9", foreground="#334155",
                        relief="flat", padding=(6, 6))
        style.map("Treeview.Heading", background=[("active", "#e3e9f5")])
        style.map("Treeview", background=[("selected", "#dbe7fb")],
                  foreground=[("selected", C_TEXT)])

        style.configure("TProgressbar", troughcolor="#e6ebf5", background=C_ACCENT,
                        bordercolor=C_BORDER, lightcolor=C_ACCENT,
                        darkcolor=C_ACCENT, thickness=10)
        style.configure("TScrollbar", background="#dfe5f0", troughcolor=C_BG,
                        bordercolor=C_BG, arrowcolor="#7c8798")
        style.map("TScrollbar", background=[("active", "#c9d3e4")])
        style.configure("Vertical.TScrollbar", width=12)
        style.configure("Separator.TFrame", background=C_BORDER)

        self.bold_font = tkfont.Font(root=self.root, family=fam,
                                     size=10, weight="bold")

        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=0)
        self.root.rowconfigure(1, weight=0)
        self.root.rowconfigure(2, weight=1)
        self.root.rowconfigure(3, weight=0)
        self.root.rowconfigure(4, weight=0)

        self._build_header()
        self._build_body()
        self._build_footer()

    # -- 顶部：标题 + 摘要行
    def _build_header(self):
        header = ttk.Frame(self.root, style="Header.TFrame", padding=(18, 12, 18, 12))
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(0, weight=1)

        ttk.Label(header, text=APP_TITLE, style="Title.TLabel").grid(
            row=0, column=0, sticky="w")
        ttk.Label(header,
                  text="检测 · 利用验证 · 攻击链  |  仅供授权渗透测试与安全研究",
                  style="Sub.TLabel").grid(row=1, column=0, sticky="w", pady=(2, 0))

        badge = tk.Label(header, text="v14.2", font=(self.font_family, 9, "bold"),
                         fg="#cfe0ff", bg="#28324a", padx=10, pady=3)
        badge.grid(row=0, column=1, rowspan=2, sticky="e")

        # 摘要条（独立一行，白底 + 左侧状态色条）
        self.summary_strip = tk.Frame(self.root, bg=C_CARD,
                                      highlightthickness=1,
                                      highlightbackground=C_BORDER)
        self.summary_strip.grid(row=1, column=0, sticky="ew", padx=12, pady=(8, 0))
        self._grade_bar = tk.Frame(self.summary_strip, bg=C_ACCENT, width=4)
        self._grade_bar.pack(side="left", fill="y")
        self.summary_label = tk.Label(
            self.summary_strip, textvariable=self.summary_var, anchor="w",
            justify="left", font=(self.font_family, 10), fg=C_TEXT, bg=C_CARD,
            padx=12, pady=8,
        )
        self.summary_label.pack(side="left", fill="x", expand=True)
        self.summary_strip.bind("<Configure>",
                                lambda e: self.summary_label.configure(
                                    wraplength=max(320, e.width - 60)))

    # -- 主体：左选项面板 + 右日志/结果
    def _build_body(self):
        body = ttk.Frame(self.root, padding=(12, 8, 12, 8))
        body.grid(row=2, column=0, sticky="nsew")
        body.columnconfigure(0, minsize=LEFT_PANEL_WIDTH, weight=0)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        # ---- 左：白卡片 = 可滚动选项区 + 固定底部操作区
        self.left = tk.Frame(body, width=LEFT_PANEL_WIDTH, bg=C_CARD,
                             highlightthickness=1, highlightbackground=C_BORDER)
        self.left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        self.left.grid_propagate(False)
        self.left.columnconfigure(0, weight=1)
        self.left.rowconfigure(0, weight=1)
        self.left.rowconfigure(1, weight=0)

        self._build_left_panel(self.left)

        right = ttk.PanedWindow(body, orient="vertical")
        right.grid(row=0, column=1, sticky="nsew")
        self._build_result_pane(right)      # 结果在上，日志在下（先看结论）
        self._build_log_pane(right)

    # -- 左侧：可滚动选项区
    def _build_left_panel(self, parent):
        # 固定底部操作区（不随滚动消失）
        tk.Frame(parent, bg=C_BORDER, height=1).grid(row=1, column=0, sticky="ew")
        action = tk.Frame(parent, bg=C_CARD)
        action.grid(row=2, column=0, sticky="ew")
        action.columnconfigure(0, weight=1)
        action.columnconfigure(1, weight=1)

        self.progress = ttk.Progressbar(action, orient="horizontal",
                                        mode="determinate", maximum=100,
                                        variable=self.progress_value)
        self.progress.grid(row=0, column=0, columnspan=2, sticky="ew",
                           padx=14, pady=(10, 4))
        ttk.Label(action, textvariable=self.progress_var, style="Card.TLabel",
                  foreground=C_MUTED).grid(row=1, column=0, columnspan=2,
                                           sticky="w", padx=14)
        self.start_btn = ttk.Button(action, text="开始扫描", style="Primary.TButton",
                                    command=self.start_scan)
        self.start_btn.grid(row=2, column=0, sticky="ew", padx=(14, 4), pady=(8, 12))
        self.stop_btn = ttk.Button(action, text="停止", style="Danger.TButton",
                                   command=self.stop_scan, state="disabled")
        self.stop_btn.grid(row=2, column=1, sticky="ew", padx=(4, 14), pady=(8, 12))

        canvas, inner = self._scroll_area(parent)
        self.options_canvas = canvas
        self.options_frame = inner

        # ---------------- 目标
        sec = self._section(inner, "目标")
        ttk.Entry(sec, textvariable=self.target_var).grid(row=1, column=0,
                                                          sticky="ew", pady=(4, 4))
        imp = ttk.Frame(sec)
        imp.grid(row=2, column=0, sticky="ew")
        for i, (text, cmd) in enumerate((("粘贴多个", self.import_targets_dialog),
                                         ("导入文件", self.import_targets_file),
                                         ("Burp 请求", self.import_raw_request))):
            imp.columnconfigure(i, weight=1)
            ttk.Button(imp, text=text, style="Ghost.TButton",
                       command=cmd).grid(row=0, column=i, sticky="ew",
                                         padx=(0 if i == 0 else 4, 0))
        ttk.Label(sec, textvariable=self.targets_var, style="Hint.TLabel").grid(
            row=3, column=0, sticky="w", pady=(4, 0))

        # ---------------- 鉴权信息
        sec = self._section(inner, "鉴权信息")
        self._field(sec, 1, "额外请求头（k: v; k2: v2）", self.headers_var)
        self._field(sec, 3, "Cookie", self.cookie_var)
        self._field(sec, 5, "账号 A（越权对比）", self.auth_a_var)
        self._field(sec, 7, "账号 B（越权对比）", self.auth_b_var)

        # ---------------- 扫描强度
        sec = self._section(inner, "扫描强度")
        ttk.Label(sec, text="报告门槛（低于该等级不测不报）",
                  style="Card.TLabel").grid(row=1, column=0, sticky="w")
        ttk.Combobox(sec, textvariable=self.min_sev_var, state="readonly",
                     values=[label for label, _ in SEV_LABELS]).grid(
            row=2, column=0, sticky="ew", pady=(3, 6))

        grid = ttk.Frame(sec)
        grid.grid(row=3, column=0, sticky="ew")
        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)

        def cell(r, c, label, var, lo, hi):
            box = ttk.Frame(grid)
            box.grid(row=r, column=c, sticky="ew",
                     padx=(0 if c == 0 else 6, 0), pady=(0, 6))
            box.columnconfigure(0, weight=1)
            ttk.Label(box, text=label, style="Card.TLabel").grid(row=0, column=0,
                                                                 sticky="w")
            ttk.Spinbox(box, from_=lo, to=hi, textvariable=var).grid(
                row=1, column=0, sticky="ew", pady=(2, 0))

        cell(0, 0, "并发线程", self.threads_var, 1, 64)
        cell(0, 1, "限速(req/s)", self.rate_var, 0, 1000)
        cell(1, 0, "最大爬取 URL", self.max_urls_var, 1, 100000)
        cell(1, 1, "超时(秒)", self.timeout_var, 1, 300)

        # 多目标并发
        row = ttk.Frame(sec)
        row.grid(row=4, column=0, sticky="ew", pady=(2, 0))
        row.columnconfigure(1, weight=1)
        Toggle(row, "多目标并发扫描", self.concurrent_var,
               command=self._toggle_conc, bg=C_CARD).grid(
            row=0, column=0, sticky="w")
        self.conc_spin = ttk.Spinbox(row, from_=2, to=16, width=5,
                                     textvariable=self.conc_var)
        self.conc_spin.grid(row=0, column=1, sticky="e")
        ttk.Label(sec, text="并发只对「多个目标」生效，单目标仍按线程数爬取",
                  style="Hint.TLabel", wraplength=290, justify="left").grid(
            row=5, column=0, sticky="w", pady=(2, 0))
        self._toggle_conc()

        # ---------------- 检测选项
        sec = self._section(inner, "检测选项")
        for i, (text, var) in enumerate((
                ("被动模式（非侵入式）", self.passive_var),
                ("利用级能力（读文件/取数/执行/写 Shell）", self.exploit_var),
                ("攻击链组装", self.chains_var),
                ("PoC 全库扫描", self.poc_all_var),
                ("渲染爬虫（Playwright）", self.render_var))):
            Toggle(sec, text, var, bg=C_CARD).grid(
                row=1 + i, column=0, sticky="w", pady=3)
        ttk.Label(sec, text="取消「利用级能力」= 仅检测不利用，等价于 --no-exploit",
                  style="Hint.TLabel", wraplength=290, justify="left").grid(
            row=6, column=0, sticky="w", pady=(4, 0))

        # ---------------- PoC
        sec = self._section(inner, "PoC")
        self._field(sec, 1, "标签过滤（逗号分隔，留空=按指纹匹配）", self.poc_tags_var)

        # 底部留白，保证滚到底部时最后一项不被切
        tk.Frame(inner, bg=C_CARD, height=10).pack(fill="x")

    # -- 滚动容器
    def _scroll_area(self, parent):
        holder = tk.Frame(parent, bg=C_CARD)
        holder.grid(row=0, column=0, sticky="nsew")
        holder.columnconfigure(0, weight=1)
        holder.rowconfigure(0, weight=1)

        canvas = tk.Canvas(holder, bg=C_CARD, highlightthickness=0, bd=0,
                           yscrollincrement=24)
        bar = ttk.Scrollbar(holder, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=bar.set)
        canvas.grid(row=0, column=0, sticky="nsew")
        bar.grid(row=0, column=1, sticky="ns")

        inner = tk.Frame(canvas, bg=C_CARD)
        window = canvas.create_window((0, 0), window=inner, anchor="nw")

        inner.bind("<Configure>",
                   lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>",
                    lambda e: canvas.itemconfigure(window, width=e.width))

        # 滚轮：只在与选项面板有交集时生效（Win/macOS 用 delta，X11 用 Button-4/5）
        def on_wheel(event):
            widget = self.root.winfo_containing(event.x_root, event.y_root)
            node = widget
            while node is not None:
                if node is canvas:
                    break
                node = getattr(node, "master", None)
            if node is None:
                return
            if getattr(event, "num", None) == 4:
                canvas.yview_scroll(-2, "units")
            elif getattr(event, "num", None) == 5:
                canvas.yview_scroll(2, "units")
            else:
                delta = int(getattr(event, "delta", 0) or 0)
                if delta:
                    canvas.yview_scroll(-1 if delta > 0 else 1, "units")
            return "break"

        for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            self.root.bind_all(seq, on_wheel, add="+")
        return canvas, inner

    # -- 卡片式分组
    def _section(self, parent, title):
        card = tk.Frame(parent, bg=C_CARD, highlightthickness=1,
                        highlightbackground=C_BORDER)
        card.pack(fill="x", padx=14, pady=(12, 0))
        card.columnconfigure(0, weight=1)
        head = tk.Frame(card, bg=C_CARD)
        head.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 0))
        head.columnconfigure(0, weight=1)
        ttk.Label(head, text=title, style="Section.TLabel").grid(row=0, column=0,
                                                                 sticky="w")
        tk.Frame(card, bg="#eef1f8", height=1).grid(row=0, column=1, sticky="nsew")
        body = tk.Frame(card, bg=C_CARD)
        body.grid(row=1, column=0, columnspan=2, sticky="ew", padx=12, pady=(6, 10))
        body.columnconfigure(0, weight=1)
        return body

    # -- 单个字段（label + entry）
    def _field(self, parent, row, label, var):
        ttk.Label(parent, text=label, style="Card.TLabel").grid(
            row=row, column=0, sticky="w", pady=(2, 0))
        ttk.Entry(parent, textvariable=var).grid(row=row + 1, column=0,
                                                 sticky="ew", pady=(2, 6))

    def _toggle_conc(self):
        state = "normal" if self.concurrent_var.get() else "disabled"
        try:
            self.conc_spin.configure(state=state)
        except (tk.TclError, AttributeError):
            pass

    def _build_log_pane(self, paned):
        frame = ttk.Labelframe(paned, text="运行日志", padding=(6, 4, 6, 6))
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)

        self.log_text = tk.Text(frame, height=12, wrap="word", state="disabled",
                                font=("Consolas", 9) if os.name == "nt"
                                else ("DejaVu Sans Mono", 9),
                                background="#0f1720", foreground="#e6edf3",
                                insertbackground="#e6edf3", relief="flat",
                                borderwidth=0)
        self.log_text.grid(row=0, column=0, sticky="nsew")
        log_bar = ttk.Scrollbar(frame, orient="vertical",
                                command=self.log_text.yview)
        log_bar.grid(row=0, column=1, sticky="ns")
        self.log_text.configure(yscrollcommand=log_bar.set)
        self._append_log("就绪：填写目标 URL 后点击「开始扫描」。")

        paned.add(frame, weight=3)

    def _build_result_pane(self, paned):
        frame = ttk.Labelframe(paned, text="扫描结果", padding=(6, 4, 6, 6))
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)

        columns = ("severity", "category", "detail", "url")
        self.tree = ttk.Treeview(frame, columns=columns, show="headings",
                                 selectmode="browse")
        self.tree.heading("severity", text="等级")
        self.tree.heading("category", text="分类")
        self.tree.heading("detail", text="描述")
        self.tree.heading("url", text="URL")
        self.tree.column("severity", width=86, minwidth=70, anchor="center",
                         stretch=False)
        self.tree.column("category", width=150, minwidth=90, stretch=False)
        self.tree.column("detail", width=380, minwidth=160, stretch=True)
        self.tree.column("url", width=320, minwidth=120, stretch=True)
        for sev, (fg, bg) in SEVERITY_STYLE.items():
            self.tree.tag_configure(sev, foreground=fg, background=bg)
        self.tree.grid(row=0, column=0, sticky="nsew")

        ybar = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        ybar.grid(row=0, column=1, sticky="ns")
        xbar = ttk.Scrollbar(frame, orient="horizontal", command=self.tree.xview)
        xbar.grid(row=1, column=0, sticky="ew")
        self.tree.configure(yscrollcommand=ybar.set, xscrollcommand=xbar.set)
        self.tree.bind("<Double-1>", self._show_finding_detail)

        paned.add(frame, weight=4)

    def _build_footer(self):
        # 底部固定条：必须独占最后一行（row=3），与主体 row=2 分开，
        # 否则会和主体挤在同一格里、被画到页面中间。
        ttk.Frame(self.root, height=1, style="Separator.TFrame").grid(
            row=3, column=0, sticky="ew")
        footer = ttk.Frame(self.root, padding=(14, 6, 14, 10))
        footer.grid(row=4, column=0, sticky="ew")

        ttk.Label(footer, text="报告导出：", foreground="#6b7280").pack(side="left")

        self._export_buttons = []
        specs = [
            ("json", "导出 JSON", "save_json", ".json", "JSON 报告"),
            ("html", "导出 HTML", "save_html", ".html", "HTML 报告"),
            ("md", "导出 Markdown", "save_markdown", ".md", "Markdown 报告"),
            ("csv", "导出 CSV", "save_csv", ".csv", "CSV 报告"),
            ("sarif", "导出 SARIF", "save_sarif", ".sarif", "SARIF 报告"),
        ]
        for key, label, fn_name, ext, desc in specs:
            btn = ttk.Button(footer, text=label, state="disabled",
                             command=lambda k=key: self.export_report(k))
            btn.pack(side="left", padx=2)
            self._export_buttons.append(btn)

        ttk.Button(footer, text="打开报告目录",
                   command=self.open_report_dir).pack(side="left", padx=(10, 2))

    # ------------------------------------------------------------ 日志
    def _install_stdout(self):
        sys.stdout = _TextStream(self)

    def _restore_stdout(self):
        if sys.stdout is not self._stdout_backup:
            try:
                sys.stdout = self._stdout_backup
            except Exception:                   # noqa: BLE001
                pass

    def _append_log(self, text):
        """主线程内调用：向只读日志 Text 追加一行并滚到底部。"""
        if not self._alive:
            return
        line = colors.Colors.strip(str(text)).rstrip("\r\n")
        try:
            self.log_text.configure(state="normal")
            self.log_text.insert("end", line + "\n")
            total = int(self.log_text.index("end-1c").split(".")[0])
            if total > MAX_LOG_LINES:
                self.log_text.delete("1.0", f"{total - MAX_LOG_LINES}.0")
            self.log_text.configure(state="disabled")
            self.log_text.see("end")
        except tk.TclError:
            pass

    # ------------------------------------------------------------ 线程与投递
    def _post(self, func, *args):
        """从任意线程投递 UI 更新：只入队，绝不跨线程调用 Tk。

        主线程调用时直接执行；子线程一律入队，由 _pump_ui 在主线程批量取出，
        Tcl 解释器只被主线程触碰（跨线程 after 会在高并发日志下死锁）。
        """
        if not self._alive:
            return
        if threading.current_thread() is threading.main_thread():
            self._safe_call(func, args)
            return
        try:
            self._ui_queue.put_nowait((func, args))
        except queue.Full:
            try:                                  # 丢最旧一条，保证新日志不丢
                self._ui_queue.get_nowait()
                self._ui_queue.put_nowait((func, args))
            except (queue.Empty, queue.Full):
                pass

    def _pump_ui(self):
        """主线程泵：每 40ms 取一批投递任务执行后重新排期。"""
        if not self._alive:
            return
        ran = 0
        while ran < 500:
            try:
                func, args = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            self._safe_call(func, args)
            ran += 1
        try:
            self._pump_id = self.root.after(40, self._pump_ui)
        except tk.TclError:
            self._pump_id = None

    def _cancel_afters(self):
        """窗口销毁前撤销还没执行的投递，避免 Tk 报 invalid command name。"""
        for aid in list(self._after_ids):
            try:
                self.root.after_cancel(aid)
            except (tk.TclError, ValueError):
                pass
        self._after_ids.clear()

    def _safe_call(self, func, args):
        if not self._alive:
            return
        try:
            func(*args)
        except tk.TclError:
            pass

    def _on_progress(self, module_name, done, total, findings):
        """progress 回调（扫描线程内执行）：停止请求在这里以中断形式生效。"""
        if self._stop.is_set():
            raise KeyboardInterrupt("用户停止了扫描")
        self._post(self._update_progress, module_name, done, total, findings)

    def _update_progress(self, module_name, done, total, findings):
        if not self._alive:
            return
        total = max(int(total or 1), 1)
        self.progress.configure(maximum=total)
        self.progress_value.set(min(done, total))
        self.progress_var.set(f"[{done}/{total}] {module_name} · 已发现 {findings} 项")

    def _worker(self, cfgs, concurrent=False, conc=3):
        """后台扫描线程：跑 engine 并合并结果；不触碰任何控件。

        concurrent=True 时用线程池并发处理多个目标（每个目标内部仍按
        cfg.threads 爬取）；合并结果时加锁，停止信号同样生效。
        """
        if isinstance(cfgs, ScanConfig):
            cfgs = [cfgs]
        merged = None
        lock = threading.Lock()
        total = len(cfgs)

        def merge(result):
            nonlocal merged
            if result is None:
                return
            with lock:
                if merged is None:
                    merged = result
                else:
                    merged.merge(result)

        def one(idx, cfg):
            if self._stop.is_set():
                return None
            if total > 1:
                self._post(self._set_stage,
                           f"[{idx}/{total}] {cfg.normalized_target()}")
            try:
                return run_scan(cfg, progress=self._on_progress, verbose=True)
            except KeyboardInterrupt:
                return None

        try:
            if concurrent and total > 1:
                from concurrent.futures import ThreadPoolExecutor

                workers = max(2, min(int(conc or 3), total))
                with ThreadPoolExecutor(max_workers=workers,
                                        thread_name_prefix="wvs-target") as pool:
                    for result in pool.map(lambda p: one(*p), enumerate(cfgs, 1)):
                        merge(result)
                    if self._stop.is_set():
                        raise KeyboardInterrupt("用户停止了扫描")
            else:
                for idx, cfg in enumerate(cfgs, 1):
                    if self._stop.is_set():
                        raise KeyboardInterrupt("用户停止了扫描")
                    merge(one(idx, cfg))
        except KeyboardInterrupt:
            if merged is not None:
                self._post(self._finish_done, merged)
            else:
                self._post(self._finish_stopped)
            return
        except BaseException as e:              # noqa: BLE001 - 兜底展示异常
            self._post(self._finish_failed, e, traceback.format_exc())
            return
        self._post(self._finish_done, merged)

    def _set_stage(self, text):
        if self._alive:
            self.progress_var.set(text)

    # ------------------------------------------------------------ 扫描控制
    def _targets_hint(self):
        n = len(self._targets)
        if n <= 1:
            return "当前：单目标"
        return f"当前：{n} 个目标（顺序扫描，结果合并）"

    def _sync_targets(self, items):
        """导入的目标列表去重、补协议、写回输入框。"""
        cleaned = []
        for item in items:
            item = str(item or "").strip()
            if not item or item.startswith("#"):
                continue
            if "://" not in item:
                item = "http://" + item
            if item not in cleaned:
                cleaned.append(item)
        if not cleaned:
            return
        self._targets = cleaned
        self.target_var.set(cleaned[0])
        self.targets_var.set(self._targets_hint())

    def import_targets_dialog(self):
        text = self._ask_text("批量导入目标",
                              "每行一个 URL（也支持 host:port，自动补 http://）")
        if text:
            self._sync_targets(text.splitlines())

    def import_targets_file(self):
        path = filedialog.askopenfilename(
            parent=self.root, title="选择目标文件",
            filetypes=[("文本文件", "*.txt *.lst *.csv"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            with io.open(path, encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
        except OSError as e:
            messagebox.showerror("读取失败", f"无法读取文件：\n{e}", parent=self.root)
            return
        self._sync_targets(lines)
        self._append_log(f"[*] 已导入 {len(self._targets)} 个目标：{path}")

    def import_raw_request(self):
        path = filedialog.askopenfilename(
            parent=self.root, title="选择 Burp 原始请求（Copy as raw / Save item）",
            filetypes=[("HTTP 请求", "*.txt *.http *.req"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            req = load_raw_request(path, "http")
        except (OSError, ValueError) as e:
            messagebox.showerror("导入失败", f"解析原始请求失败：\n{e}",
                                 parent=self.root)
            return
        self._sync_targets([req["target"]])
        if req["headers"]:
            self.headers_var.set("; ".join(f"{k}: {v}"
                                           for k, v in req["headers"].items()))
        if req["cookies"]:
            self.cookie_var.set("; ".join(f"{k}={v}"
                                          for k, v in req["cookies"].items()))
        self._append_log(f"[*] 已导入原始请求：{req['method']} {req['target']} "
                         f"（头 {len(req['headers'])} 项 / Cookie "
                         f"{len(req['cookies'])} 项）")

    def _ask_text(self, title, hint):
        """弹一个多行输入框，返回文本（取消返回空串）。"""
        win = tk.Toplevel(self.root)
        win.title(title)
        win.geometry("560x320")
        win.transient(self.root)
        win.grab_set()
        ttk.Label(win, text=hint, foreground="#6b7280").pack(anchor="w", padx=12,
                                                            pady=(10, 4))
        box = tk.Text(win, wrap="none", font=("Consolas", 9), undo=True)
        box.pack(fill="both", expand=True, padx=12, pady=4)
        result = {"text": ""}

        def ok():
            result["text"] = box.get("1.0", "end")
            win.destroy()

        bar = ttk.Frame(win)
        bar.pack(fill="x", padx=12, pady=(0, 10))
        ttk.Button(bar, text="确定", command=ok).pack(side="right")
        ttk.Button(bar, text="取消", command=win.destroy).pack(side="right", padx=6)
        box.focus_set()
        self.root.wait_window(win)
        return result["text"]

    @staticmethod
    def _parse_headers(text):
        """'k: v; k2: v2' → dict（也接受换行分隔）。"""
        out = {}
        for chunk in re.split(r"[;\n]", str(text or "")):
            if ":" not in chunk:
                continue
            key, _, val = chunk.partition(":")
            key, val = key.strip(), val.strip()
            if key and val:
                out[key] = val
        return out

    @staticmethod
    def _parse_cookies(text):
        out = {}
        for chunk in re.split(r"[;\n]", str(text or "")):
            if "=" not in chunk:
                continue
            key, _, val = chunk.partition("=")
            key, val = key.strip(), val.strip()
            if key:
                out[key] = val
        return out

    def _collect_cfg(self, target=None):
        target = (target or self.target_var.get()).strip()
        if not target:
            raise ValueError("请先填写目标 URL，例如 https://example.com")

        cfg = self._base_config()
        cfg.target = target
        cfg.threads = _to_int(self.threads_var.get(), 10, 1, 64)
        cfg.rate = _to_float(self.rate_var.get(), 0.0, 0.0, 1000.0)
        cfg.max_urls = _to_int(self.max_urls_var.get(), 100, 1, 100000)
        cfg.timeout = _to_float(self.timeout_var.get(), 10.0, 1.0, 300.0)

        cfg.passive = bool(self.passive_var.get())
        cfg.exploit = bool(self.exploit_var.get())
        cfg.chains = bool(self.chains_var.get())
        cfg.poc_all = bool(self.poc_all_var.get())
        cfg.render = bool(self.render_var.get())
        cfg.auth_a = self.auth_a_var.get().strip() or None
        cfg.auth_b = self.auth_b_var.get().strip() or None
        cfg.poc_tags = _split_list(self.poc_tags_var.get())
        cfg.min_severity = _SEV_KEY.get(self.min_sev_var.get(), "medium")
        headers = self._parse_headers(self.headers_var.get())
        if headers:
            cfg.headers.update(headers)
        cookies = self._parse_cookies(self.cookie_var.get())
        if cookies:
            cfg.cookies.update(cookies)

        try:
            cfg.skip = set(getattr(cfg, "skip", set()) or set())
        except TypeError:
            cfg.skip = set()
        return cfg

    def start_scan(self):
        if self._running:
            return
        targets = list(self._targets) or [self.target_var.get().strip()]
        targets = [t for t in targets if t]
        if not targets:
            messagebox.showwarning("参数有误", "请先填写目标 URL，例如 https://example.com",
                                   parent=self.root)
            return
        try:
            cfgs = [self._collect_cfg(t) for t in targets]
        except (ValueError, TypeError) as e:
            messagebox.showwarning("参数有误", str(e), parent=self.root)
            return
        cfg = cfgs[0]

        self._running = True
        self._stop.clear()
        self._result = None
        self._findings.clear()
        self._clear_results()
        self._set_export_enabled(False)
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.progress.configure(maximum=100)
        self.progress_value.set(0)
        concurrent = bool(self.concurrent_var.get()) and len(cfgs) > 1
        conc = _to_int(self.conc_var.get(), 3, 2, 16) if concurrent else 1
        self._concurrent = concurrent

        head = cfg.normalized_target()
        if len(cfgs) > 1:
            mode = f"并发 {min(conc, len(cfgs))}" if concurrent else "顺序"
            head = f"{head} 等 {len(cfgs)} 个目标（{mode}）"
        self.summary_var.set(f"正在扫描 {head} …")
        self.summary_label.configure(fg="#1f2937")
        self.progress_var.set("正在初始化扫描计划…")

        self._append_log("")
        self._append_log("─" * 62)
        self._append_log(f"[*] 开始扫描：{', '.join(c.normalized_target() for c in cfgs[:5])}"
                         + (" …" if len(cfgs) > 5 else ""))
        self._append_log(f"[*] 线程={cfg.threads} 限速={cfg.rate}/s "
                         f"最大URL={cfg.max_urls} 超时={cfg.timeout}s")
        self._append_log(f"[*] 模式：{'被动' if cfg.passive else '主动'} · "
                         f"{'利用级' if cfg.exploit else '仅检测'} · "
                         f"攻击链={'开' if cfg.chains else '关'} · "
                         f"PoC全库={'开' if cfg.poc_all else '关'} · "
                         f"门槛={cfg.min_severity}")
        if len(cfgs) > 1:
            if concurrent:
                self._append_log(f"[*] 多目标模式：{len(cfgs)} 个目标 · 并发 "
                                 f"{min(conc, len(cfgs))} 路，结果合并后统一导出")
            else:
                self._append_log(f"[*] 多目标模式：{len(cfgs)} 个目标顺序扫描，"
                                 f"结果合并后统一导出")
        if cfg.render:
            self._append_log("[提示] 已启用渲染爬虫：需要本机安装 playwright"
                             "（pip install playwright 且 playwright install chromium），"
                             "未安装时该模块会自动跳过。")
        if cfg.auth_a or cfg.auth_b:
            self._append_log(f"[*] 越权对比账号：A={'有' if cfg.auth_a else '无'} · "
                             f"B={'有' if cfg.auth_b else '无'}")

        self._thread = threading.Thread(target=self._worker,
                                        args=(cfgs, concurrent, conc),
                                        name="wvs-gui-scan", daemon=True)
        self._thread.start()

    def stop_scan(self):
        if not self._running:
            return
        self._stop.set()
        self.stop_btn.configure(state="disabled")
        self.progress_var.set("正在停止：等待当前模块收尾…")
        self._append_log("[-] 已请求停止，等待当前模块收尾后生成部分结果…")

    def _set_export_enabled(self, enabled):
        state = "normal" if enabled else "disabled"
        for btn in getattr(self, "_export_buttons", []):
            btn.configure(state=state)

    def _clear_results(self):
        if not hasattr(self, "tree"):
            return
        for iid in self.tree.get_children(""):
            self.tree.delete(iid)
        self._findings.clear()

    # ------------------------------------------------------------ 收尾
    def _finish_done(self, result):
        """主线程内调用：填充结果表、更新摘要、恢复按钮。"""
        if not self._alive:
            return
        self._running = False
        self._result = result
        stopped = self._stop.is_set()
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.progress_var.set("扫描已停止（结果不完整）" if stopped else "扫描完成")
        self.progress.configure(maximum=100)
        self.progress_value.set(100)
        self._set_export_enabled(True)

        self._populate_tree(result)
        counts = result.summary()
        score = result.risk_score()
        grade = result.risk_grade()
        store = getattr(result, "store", None)
        # store.count() 在新版里返回分类计数字典，旧版返回 int，这里都兼容
        try:
            raw = store.count() if store is not None else 0
            loot = sum(raw.values()) if isinstance(raw, dict) else int(raw)
        except Exception:                       # noqa: BLE001
            loot = 0
        summary = (f"风险评分 {score}/100（{grade}） · 耗时 {result.elapsed()} · "
                   f"请求 {result.request_count} · 发现 {len(result.findings)} · "
                   f"战利品 {loot}  ·  分布 C:{counts['CRITICAL']} H:{counts['HIGH']} "
                   f"M:{counts['MEDIUM']} L:{counts['LOW']} I:{counts['INFO']}")
        prefix = "已停止 · " if stopped else "扫描完成 · "
        self.summary_var.set(prefix + summary)
        self.summary_label.configure(fg=GRADE_COLOR.get(grade, "#1f2937"))

        self._append_log(f"[+] {'已停止（部分结果）' if stopped else '扫描完成'} · {summary}")
        chains = getattr(result, "chains", None) or []
        if chains:
            self._append_log(f"[*] 攻击链 {len(chains)} 条：" +
                             "；".join(str(c.get("name", "")) for c in chains))

    def _finish_stopped(self):
        if not self._alive:
            return
        self._running = False
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.progress_var.set("已停止")
        self.progress_value.set(0)
        self.summary_var.set("扫描已停止（未拿到结果对象）")
        self._append_log("[-] 扫描已停止。")

    def _finish_failed(self, exc, tb_text):
        if not self._alive:
            return
        self._running = False
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.progress_var.set("扫描失败")
        self.summary_var.set(f"扫描失败：{exc}")
        self.summary_label.configure(fg="#c62828")
        self._append_log(f"[!] 扫描异常：{exc}")
        self._append_log(tb_text)
        messagebox.showerror("扫描失败", f"扫描过程中出现异常：\n{exc}",
                             parent=self.root)

    def _populate_tree(self, result):
        self._clear_results()
        order = _severity_order()
        items = sorted(result.findings,
                       key=lambda f: (order.get(str(f.severity).upper(), 9),
                                      f.category, f.url or ""))
        for idx, f in enumerate(items):
            sev = str(f.severity).upper()
            iid = self.tree.insert(
                "", "end",
                values=(sev, f.category, f.detail, f.url or "-"),
                tags=(sev,) if sev in SEVERITY_STYLE else (),
            )
            self._findings[iid] = f
        if items:
            self.tree.see(self.tree.get_children("")[0])

    def _show_finding_detail(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        finding = self._findings.get(sel[0])
        if finding is None:
            return

        sev = str(finding.severity).upper()
        fg, bg = SEVERITY_STYLE.get(sev, ("#374151", "#f3f4f6"))

        win = tk.Toplevel(self.root)
        win.title(f"{sev} · {finding.category} — 漏洞详情")
        win.geometry("1240x760")
        win.minsize(900, 520)
        win.transient(self.root)
        win.configure(bg=C_BG)

        # ---- 顶部：等级徽标 + 分类 + URL + 描述/证据
        top = tk.Frame(win, bg=C_CARD, highlightthickness=1,
                       highlightbackground=C_BORDER)
        top.pack(fill="x", padx=12, pady=(12, 6))
        top.columnconfigure(1, weight=1)

        tk.Label(top, text=sev, font=(self.font_family, 10, "bold"),
                 fg=fg, bg=bg, padx=12, pady=4).grid(row=0, column=0,
                                                   sticky="nw", padx=12, pady=(12, 6))
        head = tk.Frame(top, bg=C_CARD)
        head.grid(row=0, column=1, sticky="ew", padx=(0, 12), pady=(10, 4))
        head.columnconfigure(0, weight=1)
        tk.Label(head, text=f"{finding.category}  ·  置信度 {finding.confidence}",
                 font=(self.font_family, 12, "bold"), fg=C_TEXT, bg=C_CARD,
                 anchor="w").grid(row=0, column=0, sticky="w")
        tk.Label(head, text=finding.url or "-", font=(self.font_family, 9),
                 fg=C_ACCENT, bg=C_CARD, anchor="w").grid(row=1, column=0,
                                                         sticky="w", pady=(2, 0))

        tk.Label(top, text=finding.detail, font=(self.font_family, 10),
                 fg=C_TEXT, bg=C_CARD, anchor="w", justify="left",
                 wraplength=1080).grid(row=1, column=0, columnspan=2,
                                       sticky="ew", padx=12, pady=(0, 2))
        ev = str(finding.evidence or "（无）")[:800]
        tk.Label(top, text="证据：" + ev.replace("\n", "  "),
                 font=(self.font_family, 9), fg=C_MUTED, bg=C_CARD, anchor="w",
                 justify="left", wraplength=1080).grid(row=2, column=0,
                                                       columnspan=2, sticky="ew",
                                                       padx=12, pady=(0, 12))

        # ---- 中部：请求 | 响应 左右分栏（一屏看完）
        body = ttk.PanedWindow(win, orient="horizontal")
        body.pack(fill="both", expand=True, padx=12, pady=0)

        request = getattr(finding, "http_request", "") or (
            "（未捕获请求报文）\n\n"
            "可能原因：该结论由多个响应共同判定（聚合视图只保留首条），\n"
            "或扫描时使用了 --no-http-capture。")
        response = getattr(finding, "http_response", "") or "（未捕获响应报文）"
        req_box = self._raw_pane(body, "HTTP 请求", request, "请求")
        resp_box = self._raw_pane(body, "HTTP 响应", response, "响应")
        body.add(req_box["frame"], weight=1)
        body.add(resp_box["frame"], weight=1)

        # ---- 底部操作
        bar = tk.Frame(win, bg=C_BG)
        bar.pack(fill="x", padx=12, pady=10)

        def copy_box(box, name):
            self.root.clipboard_clear()
            self.root.clipboard_append(box.get("1.0", "end").rstrip("\n"))
            self._append_log(f"[*] 已复制{name}报文到剪贴板")

        ttk.Button(bar, text="复制请求", style="Ghost.TButton",
                   command=lambda: copy_box(req_box["text"], "请求")).pack(side="left")
        ttk.Button(bar, text="复制响应", style="Ghost.TButton",
                   command=lambda: copy_box(resp_box["text"], "响应")).pack(side="left",
                                                                    padx=6)
        ttk.Button(bar, text="复制全部", style="Ghost.TButton",
                   command=lambda: self._copy_all_finding(finding)).pack(side="left")
        ttk.Button(bar, text="关闭", style="Primary.TButton",
                   command=win.destroy).pack(side="right")
        win.bind("<Escape>", lambda _e: win.destroy())
        win.focus_set()

    def _copy_all_finding(self, finding):
        text = "\n\n".join([
            f"===== 详情 =====\n等级：{finding.severity}（{finding.confidence}）"
            f"\n分类：{finding.category}\nURL：{finding.url or '-'}"
            f"\n描述：{finding.detail}\n证据：\n{finding.evidence or '（无）'}",
            "===== 请求 =====\n" + (getattr(finding, "http_request", "") or "（无）"),
            "===== 响应 =====\n" + (getattr(finding, "http_response", "") or "（无）"),
        ])
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self._append_log("[*] 已复制完整详情到剪贴板")

    def _raw_pane(self, paned, title, text, label):
        """左右分栏里的一栏：标题条 + 只读等宽文本 + 滚动条。"""
        frame = tk.Frame(paned, bg=C_CARD, highlightthickness=1,
                         highlightbackground=C_BORDER)
        frame.rowconfigure(1, weight=1)
        frame.columnconfigure(0, weight=1)

        bar = tk.Frame(frame, bg="#f7f9fd")
        bar.grid(row=0, column=0, columnspan=2, sticky="ew")
        tk.Label(bar, text=title, bg="#f7f9fd", fg=C_ACCENT,
                 font=(self.font_family, 10, "bold"), padx=10, pady=6).pack(side="left")
        tk.Label(bar, text=f"{len(text)} 字符", bg="#f7f9fd", fg=C_MUTED,
                 font=(self.font_family, 9), padx=10).pack(side="right")

        if not hasattr(self, "_mono_font"):
            family = "Consolas" if os.name == "nt" else "DejaVu Sans Mono"
            self._mono_font = tkfont.Font(root=self.root, family=family, size=9)
        box = tk.Text(frame, wrap="none", font=self._mono_font, bg="#ffffff",
                      fg="#0f172a", relief="flat", padx=10, pady=8,
                      insertbackground=C_TEXT, undo=False)
        box.grid(row=1, column=0, sticky="nsew")
        ys = ttk.Scrollbar(frame, orient="vertical", command=box.yview)
        ys.grid(row=1, column=1, sticky="ns")
        xs = ttk.Scrollbar(frame, orient="horizontal", command=box.xview)
        xs.grid(row=2, column=0, sticky="ew")
        box.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)

        # 简单着色：请求行/状态行加粗色，头部字段名淡蓝
        box.insert("1.0", str(text))
        try:
            box.tag_configure("line0", foreground=C_ACCENT_DK,
                              font=(self._mono_font.actual("family"), 9, "bold"))
            box.tag_add("line0", "1.0", "1.end")
            box.tag_configure("hdr", foreground="#4a5568")
            line = 2
            while True:
                idx = f"{line}.0"
                content = box.get(idx, f"{line}.end")
                if not content:
                    break
                if content.strip() == "":
                    break
                box.tag_add("hdr", idx, f"{line}.end")
                line += 1
        except tk.TclError:
            pass
        box.configure(state="disabled")
        return {"frame": frame, "text": box, "label": label}

    # ------------------------------------------------------------ 导出
    def export_report(self, key):
        if self._result is None:
            messagebox.showinfo("导出报告", "还没有可导出的扫描结果，请先完成一次扫描。",
                                parent=self.root)
            return
        mapping = {
            "json": ("save_json", ".json", "JSON 报告"),
            "html": ("save_html", ".html", "HTML 报告"),
            "md": ("save_markdown", ".md", "Markdown 报告"),
            "csv": ("save_csv", ".csv", "CSV 报告"),
            "sarif": ("save_sarif", ".sarif", "SARIF 报告"),
        }
        fn_name, ext, desc = mapping[key]
        func = getattr(report_mod, fn_name, None)
        if not callable(func):
            messagebox.showinfo("导出报告", "当前版本不支持", parent=self.root)
            self._append_log(f"[-] 当前版本不支持导出 {desc}（utils/report 无 {fn_name}）。")
            return

        try:
            os.makedirs(self._report_dir, exist_ok=True)
        except OSError:
            self._report_dir = os.path.abspath(".")
        default_name = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}{ext}"
        path = filedialog.asksaveasfilename(
            parent=self.root, title=f"保存{desc}", defaultextension=ext,
            initialdir=self._report_dir, initialfile=default_name,
            filetypes=[(desc, "*" + ext), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            func(self._result, path)
        except Exception as e:                  # noqa: BLE001
            messagebox.showerror("导出失败", f"{desc} 导出失败：\n{e}",
                                 parent=self.root)
            self._append_log(f"[!] {desc} 导出失败：{e}")
            return

        self._report_dir = os.path.dirname(os.path.abspath(path)) or self._report_dir
        self._append_log(f"[+] {desc} 已保存：{path}")
        messagebox.showinfo("导出成功", f"{desc} 已保存到：\n{path}", parent=self.root)

    def open_report_dir(self):
        path = self._report_dir
        try:
            os.makedirs(path, exist_ok=True)
            _open_folder(path)
        except Exception as e:                  # noqa: BLE001
            messagebox.showinfo("打开报告目录",
                                f"无法打开目录：{path}\n{e}", parent=self.root)

    # ------------------------------------------------------------ 生命周期
    def _center_window(self):
        self.root.update_idletasks()
        w = max(MIN_WIDTH, self.root.winfo_width())
        h = max(MIN_HEIGHT, self.root.winfo_height())
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 3)
        self.root.geometry(f"{w}x{h}+{x}+{y}")

    def _on_close(self):
        if self._running:
            if not messagebox.askyesno(
                    "确认退出",
                    "扫描仍在进行中，退出将中断本次扫描。确定要退出吗？",
                    parent=self.root):
                return
            self._stop.set()
        self._alive = False
        if getattr(self, "_pump_id", None) is not None:
            try:
                self.root.after_cancel(self._pump_id)
            except tk.TclError:
                pass
            self._pump_id = None
        self._cancel_afters()
        self._restore_stdout()
        try:
            self.root.destroy()
        except tk.TclError:
            pass

    def run(self):
        self.root.mainloop()


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------
def main(cfg_defaults=None):
    """启动图形界面；cfg_defaults 可为 dict 或 ScanConfig，用作控件初值。"""
    if sys.stdout is None:                      # pythonw 下没有标准输出
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    try:
        root = tk.Tk()
    except tk.TclError:
        print("当前环境没有可用图形界面，请使用命令行模式")
        sys.exit(2)

    app = ScannerGUI(root, cfg_defaults=cfg_defaults)
    app.run()


if __name__ == "__main__":
    main()
