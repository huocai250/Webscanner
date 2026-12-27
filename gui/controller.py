"""
GUI 控制层：变量/配置收集/扫描调度/日志泵/报告导出
（自 gui/app.py 拆分，行为不变）
Author: 火柴 | GitHub: huocai250

以 Mixin 形式与 views.ViewMixin、app.ScannerGUI 组合；
方法间仍通过 self 调用，拆分不改变任何运行时行为。
"""
import copy
import io
import os
import queue
import re
import sys
import threading
import traceback
from datetime import datetime

import tkinter as tk
from tkinter import filedialog, messagebox

from core import colors
from core.config import ScanConfig
from core.engine import run_scan
from core.rawrequest import load_raw_request
from core.result import ScanResult
from gui.theme import (GRADE_COLOR, MAX_LOG_LINES, SEVERITY_STYLE, _SEV_KEY,
                       _SEV_LABEL, _open_folder, _split_list, _to_float,
                       _to_int)
from gui.widgets import _TextStream
from utils import report as report_mod


class ControllerMixin:
    """扫描调度/状态管理方法集（ScannerGUI 的控制部分）。"""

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
        """主线程泵：每 40ms 取一批投递任务执行后重新排期。

        单个回调抛任何异常都不能杀死泵：_safe_call 吞掉回调异常，
        且排期放在 finally 里——哪怕取队列/执行环节出意外，
        下一轮泵也照常排上（否则日志与进度会永久冻结）。
        """
        if not self._alive:
            return
        try:
            ran = 0
            while ran < 500:
                try:
                    func, args = self._ui_queue.get_nowait()
                except queue.Empty:
                    break
                self._safe_call(func, args)
                ran += 1
        finally:
            if self._alive:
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
        except Exception:                       # noqa: BLE001 - 回调异常不杀泵
            # 不能走 _append_log（它自己可能就是抛错的那个），
            # 写原始 stderr 留痕后继续处理后续投递。
            try:
                traceback.print_exc(file=sys.__stderr__)
            except Exception:                   # noqa: BLE001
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

    def _resolve_targets(self):
        """以输入框当前内容为准决定本次扫描目标。

        旧逻辑优先 self._targets（导入/种子列表），用户改了输入框
        仍扫旧目标。规则：
          - 输入框为空 -> []（调用方报错，不回退旧列表）
          - 输入框与导入列表首项一致（未改动）-> 扫整个导入列表
          - 输入框被改过 -> 只扫输入框这一个，并同步 _targets，
            避免下次又被旧列表带偏
        """
        typed = str(self.target_var.get() or "").strip()
        if not typed:
            return []
        imported = [str(t).strip() for t in (self._targets or []) if str(t).strip()]
        if imported and typed == imported[0]:
            return imported
        if imported != [typed]:
            self._targets = [typed]
            try:
                self.targets_var.set(self._targets_hint())
            except Exception:                   # noqa: BLE001 - 提示非关键
                pass
        return [typed]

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
        cfg.threads = _to_int(self.threads_var.get(), 10, 1)  # 线程无上限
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
        targets = self._resolve_targets()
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
            "pdf": ("save_pdf", ".pdf", "PDF 报告"),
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
