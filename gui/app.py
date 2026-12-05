"""
WebVulnScanner 图形界面（Tkinter 纯标准库实现）
Author: 火柴 | GitHub: huocai250

设计原则：
  * 只做「界面 + 线程调度」，扫描逻辑全部复用 core.engine.run_scan；
  * 报告导出全部复用 utils.report，不新增/修改任何既有模块的行为；
  * 不依赖 Flask、不引入任何第三方库、不输出 ANSI 颜色码。

线程模型：
  扫描在后台守护线程中执行，子线程绝不直接操作控件；
  所有 UI 更新都通过 self.root.after(0, ...) 投递到主线程执行。
  停止扫描 = 置 self._stop（threading.Event），并在 progress 回调里抛
  KeyboardInterrupt —— engine 已在主循环里捕获取消，会带着已有结果返回。

无显示环境（服务器 / 无 DISPLAY）：main() 捕获 tk.TclError，
打印中文提示后 sys.exit(2)。
"""
import copy
import io
import os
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
from core.result import ScanResult
from utils import report as report_mod

APP_TITLE = "WebVulnScanner v14 — 图形界面"
MIN_WIDTH = 980
MIN_HEIGHT = 680
LEFT_PANEL_WIDTH = 320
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

    def writable(self):
        return True

    def isatty(self):
        return False

    def write(self, data):
        try:
            self._buf += str(data)
            while "\n" in self._buf:
                line, self._buf = self._buf.split("\n", 1)
                self._app._post(self._app._append_log, line)
        except Exception:                       # noqa: BLE001 - 日志绝不打断扫描
            pass
        return len(data) if data else 0

    def flush(self):
        pass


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
        self._build_ui()
        self._install_stdout()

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
        style.configure(".", font=(self.font_family, 10))
        style.configure("Treeview", rowheight=24, font=(self.font_family, 10))
        style.configure("Treeview.Heading", font=(self.font_family, 10, "bold"))
        self.bold_font = tkfont.Font(root=self.root, family=self.font_family,
                                     size=10, weight="bold")

        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(1, weight=1)
        self.root.rowconfigure(0, weight=0)
        self.root.rowconfigure(2, weight=0)

        self._build_header()
        self._build_body()
        self._build_footer()

    # -- 顶部：标题 + 摘要行
    def _build_header(self):
        header = ttk.Frame(self.root, padding=(14, 10, 14, 4))
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(0, weight=1)

        title = ttk.Label(header, text=APP_TITLE,
                          font=(self.font_family, 15, "bold"))
        title.grid(row=0, column=0, sticky="w")
        ttk.Label(header, text="检测 + 自动化验证 · 仅供授权渗透测试使用",
                  foreground="#6b7280").grid(row=1, column=0, sticky="w", pady=(1, 4))

        self.summary_label = tk.Label(
            header, textvariable=self.summary_var, anchor="w", justify="left",
            font=(self.font_family, 10), fg="#1f2937", bg="#eef2f7",
            padx=10, pady=6, relief="flat",
        )
        self.summary_label.grid(row=2, column=0, sticky="ew")
        header.bind("<Configure>",
                    lambda e: self.summary_label.configure(
                        wraplength=max(320, e.width - 40)))

    # -- 主体：左选项面板 + 右日志/结果
    def _build_body(self):
        body = ttk.Frame(self.root, padding=(10, 6, 12, 6))
        body.grid(row=1, column=0, sticky="nsew")
        body.columnconfigure(0, minsize=LEFT_PANEL_WIDTH, weight=0)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        self.left = tk.Frame(body, width=LEFT_PANEL_WIDTH, bg="#ffffff",
                             highlightthickness=1, highlightbackground="#d6dae1")
        self.left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.left.grid_propagate(False)
        self.left.columnconfigure(0, weight=1)

        self._build_left_panel(self.left)

        right = ttk.PanedWindow(body, orient="vertical")
        right.grid(row=0, column=1, sticky="nsew")
        self._build_log_pane(right)
        self._build_result_pane(right)

    def _build_left_panel(self, parent):
        pad = {"padx": 12}
        row = 0

        # ---- 目标
        ttk.Label(parent, text="目标 URL").grid(
            row=row, column=0, sticky="w", pady=(12, 2), **pad); row += 1
        self.target_entry = ttk.Entry(parent, textvariable=self.target_var)
        self.target_entry.grid(row=row, column=0, sticky="ew", **pad); row += 1

        # ---- 扫描参数（2×2）
        params = ttk.Frame(parent)
        params.grid(row=row, column=0, sticky="ew", pady=(10, 0), **pad); row += 1
        params.columnconfigure(0, weight=1)
        params.columnconfigure(1, weight=1)

        def add_param(r, c, label, var, lo, hi):
            cell = ttk.Frame(params)
            cell.grid(row=r, column=c, sticky="ew", padx=(0, 6), pady=(0, 6))
            ttk.Label(cell, text=label).grid(row=0, column=0, sticky="w")
            ttk.Spinbox(cell, from_=lo, to=hi, textvariable=var, width=8).grid(
                row=1, column=0, sticky="ew")
            cell.columnconfigure(0, weight=1)

        add_param(0, 0, "并发线程", self.threads_var, 1, 64)
        add_param(0, 1, "限速(req/s，0=不限)", self.rate_var, 0, 1000)
        add_param(1, 0, "最大爬取 URL", self.max_urls_var, 1, 100000)
        add_param(1, 1, "超时(秒)", self.timeout_var, 1, 300)

        # ---- 勾选项
        opts = ttk.Frame(parent)
        opts.grid(row=row, column=0, sticky="ew", pady=(4, 0), **pad); row += 1
        opts.columnconfigure(0, weight=1)
        opts.columnconfigure(1, weight=1)
        checks = [
            ("被动模式（非侵入式）", self.passive_var),
            ("利用级能力", self.exploit_var),
            ("攻击链组装", self.chains_var),
            ("PoC 全库扫描", self.poc_all_var),
            ("渲染爬虫（playwright）", self.render_var),
        ]
        for i, (text, var) in enumerate(checks):
            ttk.Checkbutton(opts, text=text, variable=var).grid(
                row=i // 2, column=i % 2, sticky="w", pady=2)

        note = ("说明：取消勾选「利用级能力」= 仅检测不利用（不读文件、不取数、"
                "不执行命令、不写 WebShell）。")
        ttk.Label(parent, text=note, foreground="#6b7280", wraplength=280,
                  justify="left").grid(row=row, column=0, sticky="w",
                                       pady=(2, 6), **pad); row += 1

        # ---- 越权对比账号
        ttk.Label(parent, text="账号 A（Cookie / Header，用于越权对比）").grid(
            row=row, column=0, sticky="w", **pad); row += 1
        ttk.Entry(parent, textvariable=self.auth_a_var).grid(
            row=row, column=0, sticky="ew", **pad); row += 1

        ttk.Label(parent, text="账号 B（Cookie / Header）").grid(
            row=row, column=0, sticky="w", pady=(6, 0), **pad); row += 1
        ttk.Entry(parent, textvariable=self.auth_b_var).grid(
            row=row, column=0, sticky="ew", **pad); row += 1

        # ---- PoC 标签
        ttk.Label(parent, text="PoC 标签（逗号分隔，可留空）").grid(
            row=row, column=0, sticky="w", pady=(8, 2), **pad); row += 1
        ttk.Entry(parent, textvariable=self.poc_tags_var).grid(
            row=row, column=0, sticky="ew", **pad); row += 1

        # ---- 进度 + 开始/停止
        self.progress = ttk.Progressbar(parent, orient="horizontal",
                                        mode="determinate", maximum=100,
                                        variable=self.progress_value)
        self.progress.grid(row=row, column=0, sticky="ew", pady=(14, 2), **pad); row += 1
        ttk.Label(parent, textvariable=self.progress_var,
                  foreground="#6b7280").grid(row=row, column=0, sticky="w", **pad)
        row += 1

        buttons = ttk.Frame(parent)
        buttons.grid(row=row, column=0, sticky="ew", pady=(8, 12), **pad)
        buttons.columnconfigure(0, weight=1)
        buttons.columnconfigure(1, weight=1)
        self.start_btn = ttk.Button(buttons, text="开始扫描", command=self.start_scan)
        self.start_btn.grid(row=0, column=0, sticky="ew", padx=(0, 4), ipady=4)
        self.stop_btn = ttk.Button(buttons, text="停止", command=self.stop_scan,
                                   state="disabled")
        self.stop_btn.grid(row=0, column=1, sticky="ew", padx=(4, 0), ipady=4)

        # 底部留白行：窗口拉高时多余空间落在按钮下方，控件不被拉伸
        parent.rowconfigure(row + 1, weight=1)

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
        footer = ttk.Frame(self.root, padding=(14, 4, 14, 10))
        footer.grid(row=2, column=0, sticky="ew")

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
        """从任意线程把 UI 更新投递到 Tk 主线程（唯一合法的跨线程入口）。"""
        if not self._alive:
            return
        try:
            aid = self.root.after(0, lambda f=func, a=args: self._safe_call(f, a))
            self._after_ids.add(aid)
        except (tk.TclError, RuntimeError):
            pass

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

    def _worker(self, cfg):
        """后台扫描线程：只调用 engine，不触碰任何控件。"""
        try:
            result = run_scan(cfg, progress=self._on_progress, verbose=True)
        except KeyboardInterrupt:
            self._post(self._finish_stopped)
            return
        except BaseException as e:              # noqa: BLE001 - 兜底展示异常
            self._post(self._finish_failed, e, traceback.format_exc())
            return
        self._post(self._finish_done, result)

    # ------------------------------------------------------------ 扫描控制
    def _collect_cfg(self):
        target = self.target_var.get().strip()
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

        try:
            cfg.skip = set(getattr(cfg, "skip", set()) or set())
        except TypeError:
            cfg.skip = set()
        return cfg

    def start_scan(self):
        if self._running:
            return
        try:
            cfg = self._collect_cfg()
        except (ValueError, TypeError) as e:
            messagebox.showwarning("参数有误", str(e), parent=self.root)
            return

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
        self.summary_var.set(f"正在扫描 {cfg.normalized_target()} …")
        self.summary_label.configure(fg="#1f2937")
        self.progress_var.set("正在初始化扫描计划…")

        self._append_log("")
        self._append_log("─" * 62)
        self._append_log(f"[*] 开始扫描：{cfg.normalized_target()}")
        self._append_log(f"[*] 线程={cfg.threads} 限速={cfg.rate}/s "
                         f"最大URL={cfg.max_urls} 超时={cfg.timeout}s")
        self._append_log(f"[*] 模式：{'被动' if cfg.passive else '主动'} · "
                         f"{'利用级' if cfg.exploit else '仅检测'} · "
                         f"攻击链={'开' if cfg.chains else '关'} · "
                         f"PoC全库={'开' if cfg.poc_all else '关'}")
        if cfg.render:
            self._append_log("[提示] 已启用渲染爬虫：需要本机安装 playwright"
                             "（pip install playwright 且 playwright install chromium），"
                             "未安装时该模块会自动跳过。")
        if cfg.auth_a or cfg.auth_b:
            self._append_log(f"[*] 越权对比账号：A={'有' if cfg.auth_a else '无'} · "
                             f"B={'有' if cfg.auth_b else '无'}")

        self._thread = threading.Thread(target=self._worker, args=(cfg,),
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
        detail = (
            f"等级：{finding.severity}（置信度 {finding.confidence}）\n"
            f"分类：{finding.category}\n"
            f"URL ：{finding.url or '-'}\n"
            f"描述：{finding.detail}\n\n"
            f"证据：\n{str(finding.evidence)[:2000] or '（无）'}"
        )
        messagebox.showinfo("漏洞详情", detail, parent=self.root)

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
