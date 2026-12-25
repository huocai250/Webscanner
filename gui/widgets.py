"""
GUI 自定义控件（自 gui/app.py 拆分，行为不变）
Author: 火柴 | GitHub: huocai250
"""
import io
import os
import threading

import tkinter as tk
import tkinter.font as tkfont

from gui.theme import (C_ACCENT, C_ACCENT_DK, C_BORDER, C_CARD, C_MUTED,
                       C_SOFT, C_TEXT)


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
