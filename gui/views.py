"""
GUI 视图层：界面构建与结果展示（自 gui/app.py 拆分，行为不变）
Author: 火柴 | GitHub: huocai250

以 Mixin 形式与 controller.ControllerMixin、app.ScannerGUI 组合；
方法间仍通过 self 调用，拆分不改变任何运行时行为。
"""
import os
import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk

from gui.theme import (APP_TITLE, C_ACCENT, C_ACCENT_DK, C_BG, C_BORDER,
                       C_CARD, C_HEADER, C_HEADER_SUB, C_MUTED, C_SOFT,
                       C_TEXT, GRADE_COLOR, LEFT_PANEL_WIDTH, MIN_HEIGHT,
                       MIN_WIDTH, SEVERITY_STYLE, SEV_LABELS,
                       _severity_order)
from gui.widgets import Toggle


class ViewMixin:
    """界面构建/展示方法集（ScannerGUI 的视图部分）。"""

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

        cell(0, 0, "并发线程（无上限）", self.threads_var, 1, 1000000)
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
            ("pdf", "导出 PDF", "save_pdf", ".pdf", "PDF 报告"),
        ]
        for key, label, fn_name, ext, desc in specs:
            btn = ttk.Button(footer, text=label, state="disabled",
                             command=lambda k=key: self.export_report(k))
            btn.pack(side="left", padx=2)
            self._export_buttons.append(btn)

        ttk.Button(footer, text="打开报告目录",
                   command=self.open_report_dir).pack(side="left", padx=(10, 2))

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

    def _center_window(self):
        self.root.update_idletasks()
        w = max(MIN_WIDTH, self.root.winfo_width())
        h = max(MIN_HEIGHT, self.root.winfo_height())
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 3)
        self.root.geometry(f"{w}x{h}+{x}+{y}")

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
