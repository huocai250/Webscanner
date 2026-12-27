"""
断点续扫（功能 12）：任务状态 SQLite 检查点。

与既有 ``core/db.py`` 的区别：db.py 存的是**扫描结束后的结果**
（--resume 复用历史发现去重）；本模块存的是**扫描进行中的任务
状态**——哪些模块/URL/目标已经跑完、哪些还在排队。进程被杀、
机器重启、Ctrl-C 之后，用同一个 scan_id 重新打开即可只跑没跑完
的部分，而不是从头再来。

模型：

- ``resume_scans``   一次扫描：target / status(running|interrupted|
  done|failed) / config 快照 / meta；
- ``resume_tasks``   任务单元：task_key（模块名、URL、目标…）/
  kind / status(pending|running|done|failed|skipped) / attempts /
  result / error。``claim_next`` 原子地把 pending 领成 running，
  多 worker 并发领任务不会重复；
- ``resume_state``   任意 JSON 键值（爬虫队列、指纹、进度计数…）；
- ``resume_findings``已产出的发现（按指纹去重），中断后不丢。

崩溃恢复：进程死掉时正跑着的任务会留在 running；重新打开时
``reset_running()`` 把它们打回 pending 重跑（任务应设计成幂等，
发现有指纹去重兜底）。

用法::

    store = ResumeStore("checkpoint.db")
    scan_id = store.create_scan(target, config={...},
                                tasks=["crawler", "sqli", "xss"])
    # 续扫：scan_id 已存在时 create_scan(resume_id=...) 直接复用
    store.reset_running(scan_id)
    while (task := store.claim_next(scan_id)) is not None:
        try:
            run(task["task_key"])
            store.mark_done(scan_id, task["task_key"], result={...})
        except Exception as exc:
            store.mark_failed(scan_id, task["task_key"], exc)
    store.finish_scan(scan_id)

或用 ``Checkpoint`` 上下文管理器自动处理状态收尾。
CLI 参数注册见 ``add_resume_arguments``（--checkpoint-db /
--checkpoint-id，避免与既有 --resume <结果库 scan_id> 撞名）。

Author: 火柴 | GitHub: huocai250
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
import uuid
from typing import Iterable, Optional

SCAN_STATUSES = ("running", "interrupted", "done", "failed")
TASK_STATUSES = ("pending", "running", "done", "failed", "skipped")

SCHEMA = """
CREATE TABLE IF NOT EXISTS resume_scans (
    scan_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'running',
    config_json TEXT,
    meta_json TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    finished_at REAL
);
CREATE TABLE IF NOT EXISTS resume_tasks (
    scan_id TEXT NOT NULL,
    task_key TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'task',
    target TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    result_json TEXT,
    error TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (scan_id, task_key)
);
CREATE INDEX IF NOT EXISTS idx_resume_tasks_status
    ON resume_tasks(scan_id, status);
CREATE TABLE IF NOT EXISTS resume_state (
    scan_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value_json TEXT,
    updated_at REAL NOT NULL,
    PRIMARY KEY (scan_id, key)
);
CREATE TABLE IF NOT EXISTS resume_findings (
    scan_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    finding_json TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (scan_id, fingerprint)
);
"""


def _jsonable(value):
    """尽量原样 JSON 化；不可序列化的退化为字符串，绝不因存档崩扫描。"""
    try:
        json.dumps(value, ensure_ascii=False)
        return value
    except (TypeError, ValueError):
        if isinstance(value, dict):
            return {str(k): _jsonable(v) for k, v in value.items()}
        if isinstance(value, (list, tuple, set)):
            return [_jsonable(v) for v in value]
        return str(value)


def _dumps(value) -> str:
    return json.dumps(_jsonable(value), ensure_ascii=False)


def _loads(text, default=None):
    if not text:
        return default
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


def finding_fingerprint(finding) -> str:
    """发现指纹：dict 或 Finding 对象都可，按分类/等级/描述/URL 哈希。"""
    if isinstance(finding, dict):
        parts = [finding.get("category", ""), finding.get("severity", ""),
                 finding.get("detail", ""), finding.get("url", "")]
    else:
        parts = [getattr(finding, "category", ""), getattr(finding, "severity", ""),
                 getattr(finding, "detail", ""), getattr(finding, "url", "")]
    raw = "\x1f".join(str(p or "") for p in parts)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:32]


class ResumeStore:
    """SQLite 任务状态库。线程安全（单连接 + 锁 + WAL）。"""

    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            parent = os.path.dirname(os.path.abspath(path))
            if parent:
                os.makedirs(parent, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        if path != ":memory:":
            try:
                self.conn.execute("PRAGMA journal_mode=WAL")
            except sqlite3.Error:
                pass
        self.conn.executescript(SCHEMA)
        self.conn.commit()
        self._lock = threading.RLock()
        # 增量落盘缓存（组 C）：引擎每模块后把全部发现/状态再存一遍，
        # 无缓存时是 O(模块数 × 发现数) 的重复 INSERT+commit。
        # _known_findings[scan_id] = 已落盘指纹集（首次访问时一次
        # SELECT 预载，之后 record_finding 命中缓存直接跳过、零写）；
        # _state_hashes[(scan_id,key)] = 已落盘值的哈希，save_state
        # 值未变时不重写、不 bump updated_at。单写者假设：同一检查点
        # 同时只有一个进程在写（续扫语义本就如此）；跨实例时 DB 的
        # 主键 INSERT OR IGNORE 仍兜底去重，缓存至多多跳过一次同值写。
        self._known_findings: dict = {}
        self._state_hashes: dict = {}

    def close(self):
        with self._lock:
            try:
                self.conn.close()
            except Exception:                           # noqa: BLE001
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    # ---- 扫描 ------------------------------------------------------
    def create_scan(self, target: str, *, config=None, meta=None,
                    tasks: Iterable = None, scan_id: str = None,
                    resume_id: str = None) -> str:
        """新建扫描并登记任务；给 resume_id 且已存在则直接续用。

        续用时：状态打回 running、把崩溃遗留的 running 任务重置为
        pending、新传入的 tasks 只补登记不存在的（已完成的不会重跑）。
        返回 scan_id。
        """
        now = time.time()
        with self._lock:
            existing = None
            wanted = resume_id or scan_id
            if wanted:
                existing = self.conn.execute(
                    "SELECT scan_id FROM resume_scans WHERE scan_id=?",
                    (wanted,)).fetchone()
            if existing:
                sid = wanted
                self.conn.execute(
                    "UPDATE resume_scans SET status='running', updated_at=?,"
                    " finished_at=NULL WHERE scan_id=?", (now, sid))
                self.conn.execute(
                    "UPDATE resume_tasks SET status='pending', updated_at=?"
                    " WHERE scan_id=? AND status='running'", (now, sid))
            else:
                sid = wanted or uuid.uuid4().hex[:16]
                self.conn.execute(
                    "INSERT INTO resume_scans(scan_id,target,status,config_json,"
                    "meta_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                    (sid, str(target), "running",
                     _dumps(config) if config is not None else None,
                     _dumps(meta) if meta is not None else None, now, now))
            self.conn.commit()
        if tasks:
            self.add_tasks(sid, tasks)
        return sid

    def get_scan(self, scan_id: str) -> Optional[dict]:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM resume_scans WHERE scan_id=?",
                (scan_id,)).fetchone()
        if row is None:
            return None
        return {
            "scan_id": row["scan_id"], "target": row["target"],
            "status": row["status"],
            "config": _loads(row["config_json"], {}),
            "meta": _loads(row["meta_json"], {}),
            "created_at": row["created_at"], "updated_at": row["updated_at"],
            "finished_at": row["finished_at"],
        }

    def list_scans(self, *, status: str = None, limit: int = 50) -> list:
        sql = "SELECT scan_id FROM resume_scans"
        params: list = []
        if status:
            sql += " WHERE status=?"
            params.append(status)
        sql += " ORDER BY updated_at DESC LIMIT ?"
        params.append(int(limit))
        with self._lock:
            ids = [r[0] for r in self.conn.execute(sql, params).fetchall()]
        return [self.get_scan(sid) for sid in ids]

    def set_scan_status(self, scan_id: str, status: str) -> None:
        if status not in SCAN_STATUSES:
            raise ValueError(f"未知扫描状态: {status!r}（应为 {SCAN_STATUSES}）")
        now = time.time()
        with self._lock:
            self.conn.execute(
                "UPDATE resume_scans SET status=?, updated_at=?,"
                " finished_at=? WHERE scan_id=?",
                (status, now, now if status in ("done", "failed") else None,
                 scan_id))
            self.conn.commit()

    def finish_scan(self, scan_id: str, *, failed: bool = False) -> dict:
        self.set_scan_status(scan_id, "failed" if failed else "done")
        return self.progress(scan_id)

    def interrupt_scan(self, scan_id: str) -> None:
        self.set_scan_status(scan_id, "interrupted")

    def delete_scan(self, scan_id: str) -> None:
        with self._lock:
            for table in ("resume_tasks", "resume_state", "resume_findings",
                          "resume_scans"):
                self.conn.execute(
                    f"DELETE FROM {table} WHERE scan_id=?", (scan_id,))
            self.conn.commit()
            self._known_findings.pop(scan_id, None)
            for key in [k for k in self._state_hashes if k[0] == scan_id]:
                del self._state_hashes[key]

    # ---- 任务 ------------------------------------------------------
    @staticmethod
    def _task_fields(task):
        """任务可为字符串键，或 {key/task_key, kind, target} dict。"""
        if isinstance(task, dict):
            key = task.get("task_key") or task.get("key") or task.get("name")
            return str(key), str(task.get("kind") or "task"), task.get("target")
        return str(task), "task", None

    def add_tasks(self, scan_id: str, tasks: Iterable) -> int:
        """登记任务（已存在的忽略，保住其完成状态）。返回新增数。"""
        now = time.time()
        added = 0
        with self._lock:
            for task in tasks or []:
                key, kind, target = self._task_fields(task)
                if not key or key == "None":
                    continue
                cur = self.conn.execute(
                    "INSERT OR IGNORE INTO resume_tasks(scan_id,task_key,kind,"
                    "target,status,created_at,updated_at)"
                    " VALUES(?,?,?,?,'pending',?,?)",
                    (scan_id, key, kind, target, now, now))
                added += cur.rowcount
            self.conn.commit()
        return added

    def claim_next(self, scan_id: str, *, kind: str = None) -> Optional[dict]:
        """原子领取下一个 pending 任务并置 running（attempts+1）。

        用 BEGIN IMMEDIATE 串行化「查+改」，多 worker/多进程并发
        领取也不会把同一任务发两次。无待办返回 None。
        """
        now = time.time()
        with self._lock:
            try:
                self.conn.execute("BEGIN IMMEDIATE")
                sql = ("SELECT task_key,kind,target,attempts FROM resume_tasks"
                       " WHERE scan_id=? AND status='pending'")
                params: list = [scan_id]
                if kind:
                    sql += " AND kind=?"
                    params.append(kind)
                sql += " ORDER BY created_at, task_key LIMIT 1"
                row = self.conn.execute(sql, params).fetchone()
                if row is None:
                    self.conn.execute("COMMIT")
                    return None
                self.conn.execute(
                    "UPDATE resume_tasks SET status='running',"
                    " attempts=attempts+1, updated_at=?"
                    " WHERE scan_id=? AND task_key=?",
                    (now, scan_id, row["task_key"]))
                self.conn.execute("COMMIT")
            except Exception:
                try:
                    self.conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
        return {"scan_id": scan_id, "task_key": row["task_key"],
                "kind": row["kind"], "target": row["target"],
                "status": "running", "attempts": row["attempts"] + 1}

    def _set_task(self, scan_id, task_key, status, result=None, error=None):
        with self._lock:
            cur = self.conn.execute(
                "UPDATE resume_tasks SET status=?, result_json=?, error=?,"
                " updated_at=? WHERE scan_id=? AND task_key=?",
                (status,
                 _dumps(result) if result is not None else None,
                 str(error)[:1000] if error is not None else None,
                 time.time(), scan_id, str(task_key)))
            self.conn.commit()
            return cur.rowcount > 0

    def mark_done(self, scan_id: str, task_key, result=None) -> bool:
        return self._set_task(scan_id, task_key, "done", result=result)

    def mark_skipped(self, scan_id: str, task_key, reason: str = "") -> bool:
        return self._set_task(scan_id, task_key, "skipped", error=reason or None)

    def mark_failed(self, scan_id: str, task_key, error=None, *,
                    max_attempts: int = 1) -> str:
        """标记失败；attempts 未达 max_attempts 时打回 pending 待重试。

        返回落定的状态（'pending' 或 'failed'）。
        """
        task = self.get_task(scan_id, task_key)
        attempts = task["attempts"] if task else max_attempts
        status = "pending" if attempts < max(1, int(max_attempts)) else "failed"
        self._set_task(scan_id, task_key, status, error=error)
        return status

    def get_task(self, scan_id: str, task_key) -> Optional[dict]:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM resume_tasks WHERE scan_id=? AND task_key=?",
                (scan_id, str(task_key))).fetchone()
        return self._row_to_task(row) if row else None

    @staticmethod
    def _row_to_task(row) -> dict:
        return {
            "scan_id": row["scan_id"], "task_key": row["task_key"],
            "kind": row["kind"], "target": row["target"],
            "status": row["status"], "attempts": row["attempts"],
            "result": _loads(row["result_json"]),
            "error": row["error"],
            "created_at": row["created_at"], "updated_at": row["updated_at"],
        }

    def tasks(self, scan_id: str, *, status: str = None,
              kind: str = None) -> list:
        sql = "SELECT * FROM resume_tasks WHERE scan_id=?"
        params: list = [scan_id]
        if status:
            sql += " AND status=?"
            params.append(status)
        if kind:
            sql += " AND kind=?"
            params.append(kind)
        sql += " ORDER BY created_at, task_key"
        with self._lock:
            rows = self.conn.execute(sql, params).fetchall()
        return [self._row_to_task(r) for r in rows]

    def pending_tasks(self, scan_id: str, *, kind: str = None) -> list:
        return self.tasks(scan_id, status="pending", kind=kind)

    def remaining(self, scan_id: str, task_keys: Iterable) -> list:
        """从给定键里滤出还没跑完（非 done/skipped）的，供续扫裁剪。"""
        done = {t["task_key"] for t in self.tasks(scan_id)
                if t["status"] in ("done", "skipped")}
        return [k for k in task_keys if str(k) not in done]

    def is_done(self, scan_id: str, task_key) -> bool:
        task = self.get_task(scan_id, task_key)
        return bool(task and task["status"] in ("done", "skipped"))

    def reset_running(self, scan_id: str) -> int:
        """崩溃恢复：遗留 running 打回 pending。返回重置数。"""
        with self._lock:
            cur = self.conn.execute(
                "UPDATE resume_tasks SET status='pending', updated_at=?"
                " WHERE scan_id=? AND status='running'",
                (time.time(), scan_id))
            self.conn.commit()
            return cur.rowcount

    def progress(self, scan_id: str) -> dict:
        counts = {s: 0 for s in TASK_STATUSES}
        with self._lock:
            for status, n in self.conn.execute(
                    "SELECT status, COUNT(*) FROM resume_tasks"
                    " WHERE scan_id=? GROUP BY status", (scan_id,)):
                if status in counts:
                    counts[status] = n
        total = sum(counts.values())
        finished = counts["done"] + counts["skipped"] + counts["failed"]
        return {**counts, "total": total, "finished": finished,
                "percent": round(100.0 * finished / total, 1) if total else 100.0}

    # ---- 任意状态 / 发现 -------------------------------------------
    @staticmethod
    def _value_hash(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()

    def save_state(self, scan_id: str, key: str, value) -> bool:
        """存状态；值与已落盘的相同（哈希比对）则跳过重写。

        返回是否真的写了。首次保存某 key 时先查库里现值哈希，
        与库中一致也跳过（续扫进程重存同一状态不产生写）。
        """
        # sort_keys 规范化：dict 键序不同但内容相同也判未变
        text = json.dumps(_jsonable(value), ensure_ascii=False,
                          sort_keys=True)
        digest = self._value_hash(text)
        cache_key = (scan_id, str(key))
        with self._lock:
            known = self._state_hashes.get(cache_key)
            if known is None:
                row = self.conn.execute(
                    "SELECT value_json FROM resume_state"
                    " WHERE scan_id=? AND key=?", cache_key).fetchone()
                if row is not None:
                    # 库中旧值可能未 sort_keys，解析后规范化再比哈希
                    old = _loads(row[0], None)
                    known = self._value_hash(json.dumps(
                        _jsonable(old), ensure_ascii=False, sort_keys=True))
                    self._state_hashes[cache_key] = known
            if known == digest:
                return False
            self.conn.execute(
                "INSERT INTO resume_state(scan_id,key,value_json,updated_at)"
                " VALUES(?,?,?,?) ON CONFLICT(scan_id,key) DO UPDATE SET"
                " value_json=excluded.value_json, updated_at=excluded.updated_at",
                (scan_id, str(key), text, time.time()))
            self.conn.commit()
            self._state_hashes[cache_key] = digest
            return True

    def load_state(self, scan_id: str, key: str, default=None):
        with self._lock:
            row = self.conn.execute(
                "SELECT value_json FROM resume_state"
                " WHERE scan_id=? AND key=?", (scan_id, str(key))).fetchone()
        return _loads(row[0], default) if row else default

    def _known_fingerprints(self, scan_id: str) -> set:
        """该扫描已落盘的发现指纹集（首次一次 SELECT 预载，之后走缓存）。

        调用方须持锁。引擎每模块全量重存发现时，旧发现命中缓存
        直接跳过，不再逐条 INSERT OR IGNORE + commit（O(n²) 写）。
        """
        known = self._known_findings.get(scan_id)
        if known is None:
            known = {r[0] for r in self.conn.execute(
                "SELECT fingerprint FROM resume_findings WHERE scan_id=?",
                (scan_id,)).fetchall()}
            self._known_findings[scan_id] = known
        return known

    @staticmethod
    def _finding_payload(finding):
        if isinstance(finding, dict):
            return finding
        if hasattr(finding, "to_dict"):
            return finding.to_dict()
        return {"detail": str(finding)}

    def record_finding(self, scan_id: str, finding) -> bool:
        """存一条发现（指纹去重）；返回是否新增。

        已存在（主键 scan_id+fingerprint）直接跳过：先查内存指纹
        缓存，命中零 SQL 写；未命中才 INSERT OR IGNORE 落盘。
        """
        fingerprint = finding_fingerprint(finding)
        with self._lock:
            known = self._known_fingerprints(scan_id)
            if fingerprint in known:
                return False
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO resume_findings"
                "(scan_id,fingerprint,finding_json,created_at) VALUES(?,?,?,?)",
                (scan_id, fingerprint,
                 _dumps(self._finding_payload(finding)), time.time()))
            self.conn.commit()
            known.add(fingerprint)
            return cur.rowcount > 0

    def record_findings(self, scan_id: str, findings) -> int:
        """批量增量落盘：只写新增发现，单次 commit。返回新增数。

        供引擎每模块后全量传入 result.findings 时用——旧发现全部
        命中指纹缓存跳过，复杂度从每模块 O(n) 写降为 O(新增) 写。
        """
        now = time.time()
        added = 0
        with self._lock:
            known = self._known_fingerprints(scan_id)
            for finding in findings or []:
                fingerprint = finding_fingerprint(finding)
                if fingerprint in known:
                    continue
                cur = self.conn.execute(
                    "INSERT OR IGNORE INTO resume_findings"
                    "(scan_id,fingerprint,finding_json,created_at)"
                    " VALUES(?,?,?,?)",
                    (scan_id, fingerprint,
                     _dumps(self._finding_payload(finding)), now))
                known.add(fingerprint)
                added += cur.rowcount
            if added:
                self.conn.commit()
        return added

    def findings(self, scan_id: str) -> list:
        with self._lock:
            rows = self.conn.execute(
                "SELECT finding_json FROM resume_findings WHERE scan_id=?"
                " ORDER BY created_at", (scan_id,)).fetchall()
        return [_loads(r[0], {}) for r in rows]


class Checkpoint:
    """上下文管理器：进入时建/续扫描，退出时按成败收尾状态。

    ::

        with Checkpoint("checkpoint.db", target, tasks=modules,
                        resume_id=args.checkpoint_id) as ck:
            print(ck.scan_id)          # 打印给用户，中断后凭它续扫
            while (task := ck.claim()) is not None:
                ...
                ck.done(task)
    """

    def __init__(self, path_or_store, target: str, *, tasks: Iterable = None,
                 config=None, resume_id: str = None):
        self.store = (path_or_store if isinstance(path_or_store, ResumeStore)
                      else ResumeStore(path_or_store))
        self._owns_store = not isinstance(path_or_store, ResumeStore)
        self.target = target
        self._tasks = tasks
        self._config = config
        self._resume_id = resume_id
        self.scan_id: Optional[str] = None

    def __enter__(self) -> "Checkpoint":
        self.scan_id = self.store.create_scan(
            self.target, config=self._config, tasks=self._tasks,
            resume_id=self._resume_id)
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.scan_id:
            if exc_type is None:
                self.store.finish_scan(self.scan_id)
            elif issubclass(exc_type, KeyboardInterrupt):
                self.store.interrupt_scan(self.scan_id)
            else:
                self.store.set_scan_status(self.scan_id, "failed")
        if self._owns_store:
            self.store.close()
        return False

    # 便捷转发
    def claim(self, *, kind: str = None):
        return self.store.claim_next(self.scan_id, kind=kind)

    def done(self, task, result=None):
        key = task["task_key"] if isinstance(task, dict) else task
        return self.store.mark_done(self.scan_id, key, result=result)

    def failed(self, task, error=None, *, max_attempts: int = 1):
        key = task["task_key"] if isinstance(task, dict) else task
        return self.store.mark_failed(self.scan_id, key, error,
                                      max_attempts=max_attempts)

    def progress(self) -> dict:
        return self.store.progress(self.scan_id)


def default_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".webscanner",
                        "checkpoint.db")


# ---- CLI 接入（供 main 调用） ------------------------------------------

def add_resume_arguments(parser) -> None:
    group = parser.add_argument_group("断点续扫")
    group.add_argument("--checkpoint-db", metavar="PATH",
                       help="任务状态库路径（启用断点续扫）")
    group.add_argument("--checkpoint-id", metavar="SCAN_ID",
                       help="续扫指定的检查点 scan_id（须配合 --checkpoint-db）")
    group.add_argument("--list-checkpoints", action="store_true",
                       help="列出检查点库中的扫描后退出")


def apply_resume_args(cfg, args) -> Optional[ResumeStore]:
    """把参数写入 cfg 并返回打开的 ResumeStore（未启用返回 None）。"""
    path = getattr(args, "checkpoint_db", None)
    if not path:
        return None
    cfg.checkpoint_db = path
    cfg.checkpoint_id = getattr(args, "checkpoint_id", None)
    return ResumeStore(path)


__all__ = [
    "ResumeStore", "Checkpoint", "finding_fingerprint", "default_path",
    "add_resume_arguments", "apply_resume_args",
    "SCAN_STATUSES", "TASK_STATUSES",
]
