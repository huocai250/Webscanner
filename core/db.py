"""
扫描结果持久化（SQLite，v14）

解决的问题：
  - 扫描结束结果只在内存里，进程退出就没了；中断后无法续跑。
  - 无法回答「这次比上次多了什么/修好了什么」。

一个库文件存四张表：scans / findings / loot / chains。
`--resume <scan_id>` 复用历史发现去重，`--diff <scan_id>` 输出新增与已修复。
Author: 火柴 | GitHub: huocai250
"""
import json
import os
import sqlite3
import time
import uuid

from core.version import __tool_version__

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    started TEXT,
    finished TEXT,
    elapsed TEXT,
    requests INTEGER DEFAULT 0,
    score INTEGER DEFAULT 0,
    grade TEXT,
    tool TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    category TEXT, severity TEXT, confidence TEXT,
    detail TEXT, evidence TEXT, url TEXT, ts TEXT
);
CREATE TABLE IF NOT EXISTS loot (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    kind TEXT, name TEXT, value TEXT, source TEXT
);
CREATE TABLE IF NOT EXISTS chains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    name TEXT, severity TEXT, steps TEXT, evidence TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_key ON findings(category, detail, url);
"""


class ResultDB:
    """轻量包装：不做 ORM，够用就行。"""

    def __init__(self, path: str):
        self.path = path
        parent = os.path.dirname(os.path.abspath(path))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    # ---- 写入 ------------------------------------------------------
    def save(self, result, scan_id: str = None) -> str:
        scan_id = scan_id or uuid.uuid4().hex[:12]
        cur = self.conn.cursor()
        cur.execute(
            "INSERT OR REPLACE INTO scans(id,target,started,finished,elapsed,"
            "requests,score,grade,tool) VALUES(?,?,?,?,?,?,?,?,?)",
            (scan_id, result.target,
             result.start_time.isoformat(),
             result.end_time.isoformat() if result.end_time else "",
             result.elapsed(), result.request_count, result.risk_score(),
             result.risk_grade(), __tool_version__))
        cur.executemany(
            "INSERT INTO findings(scan_id,category,severity,confidence,detail,"
            "evidence,url,ts) VALUES(?,?,?,?,?,?,?,?)",
            [(scan_id, f.category, f.severity, f.confidence, f.detail,
              str(f.evidence or "")[:2000], f.url, f.time)
             for f in result.findings])
        store = getattr(result, "store", None)
        if store is not None:
            cur.executemany(
                "INSERT INTO loot(scan_id,kind,name,value,source) VALUES(?,?,?,?,?)",
                [(scan_id, k, n, v, s) for (k, n, v, s) in _loot_rows(store)])
        cur.executemany(
            "INSERT INTO chains(scan_id,name,severity,steps,evidence)"
            " VALUES(?,?,?,?,?)",
            [(scan_id, c["name"], c["severity"], json.dumps(c.get("steps", []),
                                                           ensure_ascii=False),
              str(c.get("evidence", ""))[:1000])
             for c in (getattr(result, "chains", []) or [])])
        self.conn.commit()
        return scan_id

    # ---- 读取 ------------------------------------------------------
    def scan_ids(self, limit: int = 20):
        cur = self.conn.execute(
            "SELECT id,target,started,score,grade FROM scans"
            " ORDER BY rowid DESC LIMIT ?", (limit,))
        return [{"id": r[0], "target": r[1], "started": r[2],
                 "score": r[3], "grade": r[4]} for r in cur.fetchall()]

    def findings(self, scan_id: str):
        cur = self.conn.execute(
            "SELECT category,severity,confidence,detail,evidence,url FROM findings"
            " WHERE scan_id=? ORDER BY id", (scan_id,))
        return [{"category": r[0], "severity": r[1], "confidence": r[2],
                 "detail": r[3], "evidence": r[4], "url": r[5]}
                for r in cur.fetchall()]

    def seen_keys(self, scan_id: str):
        """续跑用：历史发现的去重键集合。"""
        cur = self.conn.execute(
            "SELECT category,severity,detail,url FROM findings WHERE scan_id=?",
            (scan_id,))
        return {(r[0], r[1], r[2], r[3]) for r in cur.fetchall()}

    # ---- 对比 ------------------------------------------------------
    def diff(self, old_id: str, result) -> dict:
        """返回 {added: [...], fixed: [...], same: n}，按 (分类, 描述) 归并。"""
        old = {(f["category"], f["detail"]): f for f in self.findings(old_id)}
        new = {(f.category, f.detail): f for f in result.findings}
        added = [{"category": k[0], "detail": k[1], "severity": v.severity,
                  "url": v.url} for k, v in new.items() if k not in old]
        fixed = [{"category": k[0], "detail": k[1], "severity": v["severity"],
                  "url": v["url"]} for k, v in old.items() if k not in new]
        same = len(set(old) & set(new))
        return {"added": added, "fixed": fixed, "same": same}

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass


def _loot_rows(store):
    """把战利品仓库的五类条目归一成 (kind, name, value, source)。"""
    rows = []
    for c in getattr(store, "creds", []):
        rows.append(("cred", f"{c.get('user','')}@{c.get('host','')}",
                     str(c.get("secret", ""))[:500], str(c.get("service", ""))[:200]))
    for t in getattr(store, "tokens", []):
        rows.append(("token", str(t.get("kind", ""))[:200],
                     str(t.get("value", ""))[:500], str(t.get("url", ""))[:300]))
    for f in getattr(store, "files", []):
        rows.append(("file", str(f.get("path", ""))[:200],
                     str(f.get("snippet", ""))[:500], str(f.get("url", ""))[:300]))
    for sh in getattr(store, "shells", []):
        rows.append(("shell", str(sh.get("kind", ""))[:200], "",
                     str(sh.get("url", ""))[:300]))
    for ep in getattr(store, "endpoints", []):
        rows.append(("endpoint", str(ep.get("kind", ""))[:200], "",
                     str(ep.get("url", ""))[:300]))
    return rows


def open_db(path: str):
    return ResultDB(path)


def default_path() -> str:
    """默认落在用户目录，避免污染工作目录。"""
    home = os.path.expanduser("~")
    return os.path.join(home, ".webscanner", "results.db")


def stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")
