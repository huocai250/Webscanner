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

模块拆分（P1，原 1558 行单文件）：
  gui/theme.py      主题常量 + 纯函数助手
  gui/widgets.py    Toggle / _TextStream 自定义控件
  gui/views.py      ViewMixin：界面构建与结果展示
  gui/controller.py ControllerMixin：配置/调度/日志/导出
  gui/app.py        ScannerGUI（组合两个 Mixin）+ 入口 main()
拆分只搬移代码，方法体逐字保留，运行时行为不变。
"""
import os
import queue
import sys
import threading

import tkinter as tk

# 允许 `py gui/app.py` 直接运行（从项目根导入 core / utils / gui）
_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from core import colors
from gui.controller import ControllerMixin
from gui.theme import APP_TITLE, MIN_HEIGHT, MIN_WIDTH
from gui.views import ViewMixin


class ScannerGUI(ViewMixin, ControllerMixin):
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

    def run(self):
        self.root.mainloop()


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
