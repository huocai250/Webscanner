"""持续监控：定时重扫 + 与上次基线比对 + 新增发现告警。

用法::

    from core.monitor import Monitor

    def scan(target):            # 返回 ScanResult / findings 列表 / dict
        ...                      # 真实扫描由调用方注入，本模块不发请求

    mon = Monitor(["http://a.example"], scan, interval="1h",
                  on_new=lambda target, new: print(target, new),
                  state_path="monitor_state.json")
    mon.run(max_runs=3)          # 或 mon.run_forever()，另线程 mon.stop()

语义约定：
- 首次运行默认只建基线不告警（``alert_on_first=False``），
  之后每轮只对「上次没有、这次新出现」的发现触发 on_new；
- 指纹 = 类别|等级|描述|URL（URL 去 fragment），与 Finding.key 同口径；
- 状态落盘为 JSON（原子写：临时文件 + os.replace），进程重启后
  接着上次基线比，不会把存量问题当新增刷屏；
- scan_fn / on_new 抛异常不拖垮监控循环，记入该轮 report 的 errors；
- sleep 可注入（测试用 mock，不真等）；stop() 线程安全。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from datetime import datetime, timedelta
from urllib.parse import urlsplit, urlunsplit

_INTERVAL_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*$", re.I)
_UNIT_SECONDS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_interval(value) -> float:
    """解析间隔：数字=秒；字符串支持 30 / 30s / 5m / 1h / 1d。"""
    if isinstance(value, (int, float)):
        seconds = float(value)
    else:
        m = _INTERVAL_RE.match(str(value or ""))
        if not m:
            raise ValueError(f"无法解析监控间隔: {value!r}（示例 300 / 5m / 1h）")
        seconds = float(m.group(1)) * _UNIT_SECONDS[m.group(2).lower()]
    if seconds <= 0:
        raise ValueError("监控间隔必须大于 0")
    return seconds


def _finding_dict(f) -> dict:
    if isinstance(f, dict):
        return {"category": f.get("category", ""),
                "severity": str(f.get("severity", "INFO")).upper(),
                "confidence": f.get("confidence", "确认"),
                "detail": f.get("detail", ""), "evidence": f.get("evidence", ""),
                "url": f.get("url", ""), "time": f.get("time", "")}
    return {"category": getattr(f, "category", ""),
            "severity": str(getattr(f, "severity", "INFO")).upper(),
            "confidence": getattr(f, "confidence", "确认"),
            "detail": getattr(f, "detail", ""),
            "evidence": getattr(f, "evidence", ""),
            "url": getattr(f, "url", ""), "time": getattr(f, "time", "")}


def _normalize_url(url: str) -> str:
    url = str(url or "").strip()
    if not url:
        return ""
    try:
        p = urlsplit(url)
    except ValueError:
        return url
    if not p.netloc:
        return url.split("#", 1)[0]
    return urlunsplit((p.scheme.lower(), p.netloc.lower(),
                       p.path or "/", p.query, ""))


def finding_fingerprint(finding) -> str:
    """发现指纹（sha256 前 16 位）：类别|等级|描述|归一化 URL。"""
    d = _finding_dict(finding)
    raw = "|".join([str(d["category"]), d["severity"], str(d["detail"]),
                    _normalize_url(d["url"])])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def extract_findings(scan_output) -> list:
    """scan_fn 返回值归一化为 finding dict 列表。

    支持 ScanResult（.findings）、dict（{"findings": [...]}）、
    Finding/dict 列表、None（视为空）。
    """
    if scan_output is None:
        return []
    if isinstance(scan_output, dict):
        items = scan_output.get("findings", []) or []
    elif isinstance(scan_output, (list, tuple)):
        items = list(scan_output)
    else:
        items = getattr(scan_output, "findings", []) or []
    out, seen = [], set()
    for item in items:
        d = _finding_dict(item)
        fp = finding_fingerprint(d)
        if fp in seen:
            continue
        seen.add(fp)
        d["fingerprint"] = fp
        out.append(d)
    return out


def diff_findings(previous, current) -> dict:
    """两轮发现比对：{"new": [...], "resolved": [...], "unchanged": [...]}。"""
    prev = {f["fingerprint"]: f for f in extract_findings(previous)} \
        if not _is_extracted(previous) else {
            f["fingerprint"]: f for f in previous}
    curr = {f["fingerprint"]: f for f in extract_findings(current)} \
        if not _is_extracted(current) else {
            f["fingerprint"]: f for f in current}
    return {
        "new": [curr[k] for k in curr if k not in prev],
        "resolved": [prev[k] for k in prev if k not in curr],
        "unchanged": [curr[k] for k in curr if k in prev],
    }


def _is_extracted(items) -> bool:
    return isinstance(items, (list, tuple)) and all(
        isinstance(x, dict) and "fingerprint" in x for x in items)


class Monitor:
    """定时重扫监控器。scan_fn(target) 由调用方注入（真实扫描/测试 mock）。"""

    def __init__(self, targets, scan_fn, interval=3600, on_new=None,
                 on_error=None, state_path: str = None,
                 alert_on_first: bool = False, sleep_fn=None):
        if isinstance(targets, str):
            targets = [targets]
        self.targets = [str(t) for t in (targets or [])]
        if not self.targets:
            raise ValueError("监控目标不能为空")
        if not callable(scan_fn):
            raise ValueError("scan_fn 必须是可调用对象")
        self.scan_fn = scan_fn
        self.interval_seconds = parse_interval(interval)
        self.on_new = on_new
        self.on_error = on_error
        self.state_path = str(state_path) if state_path else None
        self.alert_on_first = bool(alert_on_first)
        self._sleep = sleep_fn or time.sleep
        self._stop = threading.Event()
        self.run_count = 0
        self.history: list = []
        # target -> {"fingerprints": [...], "findings": [...], "updated_at": str}
        self._state: dict = {}
        self.state_load_error = ""
        if self.state_path:
            self._load_state()

    # ------------------------------------------------------------ 状态
    def _load_state(self):
        if not os.path.isfile(self.state_path):
            return
        try:
            with open(self.state_path, encoding="utf-8") as fh:
                data = json.load(fh)
            targets = data.get("targets", {}) if isinstance(data, dict) else {}
            if isinstance(targets, dict):
                self._state = targets
            self.run_count = int(data.get("run_count", 0)) \
                if isinstance(data, dict) else 0
        except (OSError, ValueError) as exc:
            # 状态损坏不阻断监控：从空基线重建，并把原因留给调用方看
            self.state_load_error = f"{type(exc).__name__}: {exc}"
            self._state = {}

    def _save_state(self):
        if not self.state_path:
            return
        payload = {"run_count": self.run_count,
                   "updated_at": datetime.now().isoformat(timespec="seconds"),
                   "targets": self._state}
        parent = os.path.dirname(os.path.abspath(self.state_path))
        os.makedirs(parent, exist_ok=True)
        tmp = f"{self.state_path}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, self.state_path)          # 原子替换，防半截状态

    def baseline(self, target: str) -> list:
        """某目标当前基线发现（无基线返回 []）。"""
        return list((self._state.get(str(target)) or {}).get("findings", []))

    # ------------------------------------------------------------ 单轮
    def run_once(self) -> dict:
        """跑一轮：逐目标重扫、比对、告警、更新基线，返回本轮 report。"""
        self.run_count += 1
        report = {"run": self.run_count,
                  "started_at": datetime.now().isoformat(timespec="seconds"),
                  "targets": {}, "new_count": 0, "resolved_count": 0,
                  "errors": []}
        for target in self.targets:
            entry = {"total": 0, "new": [], "resolved": [],
                     "unchanged": 0, "first_run": target not in self._state,
                     "error": ""}
            try:
                current = extract_findings(self.scan_fn(target))
            except Exception as exc:             # noqa: BLE001 单目标失败不拖垮整轮
                entry["error"] = f"{type(exc).__name__}: {exc}"
                report["errors"].append({"target": target,
                                         "error": entry["error"]})
                report["targets"][target] = entry
                self._notify_error(target, exc)
                continue
            previous = self.baseline(target)
            diff = diff_findings(previous, current)
            entry["total"] = len(current)
            entry["resolved"] = diff["resolved"]
            entry["unchanged"] = len(diff["unchanged"])
            if entry["first_run"] and not self.alert_on_first:
                entry["new"] = []                # 首轮只建基线
                entry["baseline_count"] = len(current)
            else:
                entry["new"] = diff["new"]
            report["new_count"] += len(entry["new"])
            report["resolved_count"] += len(entry["resolved"])
            self._state[target] = {
                "fingerprints": [f["fingerprint"] for f in current],
                "findings": current,
                "updated_at": datetime.now().isoformat(timespec="seconds"),
            }
            report["targets"][target] = entry
            if entry["new"]:
                self._notify_new(target, entry["new"], report)
        self._save_state()
        self.history.append(report)
        return report

    def _notify_new(self, target, new_findings, report):
        if not self.on_new:
            return
        try:
            self.on_new(target, new_findings)
        except Exception as exc:                 # noqa: BLE001 告警失败不拖垮监控
            report["errors"].append(
                {"target": target,
                 "error": f"on_new 回调失败: {type(exc).__name__}: {exc}"})

    def _notify_error(self, target, exc):
        if not self.on_error:
            return
        try:
            self.on_error(target, exc)
        except Exception:                        # noqa: BLE001
            pass

    # ------------------------------------------------------------ 循环
    def next_run_at(self, from_time: datetime = None) -> datetime:
        return (from_time or datetime.now()) + timedelta(
            seconds=self.interval_seconds)

    def stop(self):
        self._stop.set()

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    def run(self, max_runs: int = None) -> list:
        """循环重扫；max_runs=None 时直到 stop()。返回每轮 report 列表。

        两轮之间睡 interval 秒（最后一轮后不睡）；sleep_fn 可注入 mock。
        """
        self._stop.clear()
        reports = []
        while not self._stop.is_set():
            reports.append(self.run_once())
            if max_runs is not None and len(reports) >= int(max_runs):
                break
            if self._stop.is_set():
                break
            self._sleep(self.interval_seconds)
        return reports

    run_forever = run


__all__ = ["Monitor", "parse_interval", "finding_fingerprint",
           "extract_findings", "diff_findings"]
