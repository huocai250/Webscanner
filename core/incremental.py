"""
增量扫描（功能 13）：页面哈希比对，只测变化的页面。

对同一目标反复扫描时（例行巡检、修复复测），绝大多数页面没变，
全量重跑注入/XSS 等主动模块既慢又给目标添负担。本模块把每个
页面的内容指纹存进 SQLite，下次先比对：

- 新页面 / 内容变了 → 需要测（``changed=True``）；
- 内容没变 → 跳过主动检测（``changed=False``）；
- 消失的页面 → ``prune_missing`` 报告并清理。

指纹设计：对**归一化后**的正文做 SHA-256。归一化抹掉每请求都变
的易变内容（CSRF token、nonce、session id、时间戳、UUID、长随机
串），否则动态页面永远「变化」，增量等于没做；但不抹普通数字/
版本号——页面从 v1.2 升到 v1.3 正是该重测的变化。状态码与关键
响应头（Content-Type/ETag/Last-Modified）也进指纹：正文没变但
从 200 变 403 同样是变化。

另存 64 位 simhash：开启 ``near_threshold`` 时，哈希不同但
simhash 汉明距离极小（改了个计数器/广告位）也判未变。

条件请求：``conditional_headers()`` 生成 If-None-Match /
If-Modified-Since，服务端回 304 时连正文都不用下。

用法::

    store = IncrementalStore("incremental.db")
    verdict = store.check(target, url, resp.text, status=resp.status_code,
                          headers=resp.headers)
    if verdict.changed:
        run_active_modules(url)
    changed, unchanged = filter_changed(store, target, pages)

CLI 参数注册见 ``add_incremental_arguments``（--incremental-db）。

Author: 火柴 | GitHub: huocai250
"""
from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Iterable, Optional
from urllib.parse import urlparse, urlunparse

# 每请求都变的易变值：只抹值、保留键名，页面结构变化仍能检出
_VOLATILE_PATTERNS = (
    # csrf/token/nonce/session 等字段值（表单、JSON、JS 赋值、meta）
    (re.compile(
        r"(?i)\b(csrf[_-]?token|_token|authenticity_token|nonce|"
        r"session[_-]?id|sid|request[_-]?id|trace[_-]?id|"
        r"__viewstate|__eventvalidation|viewstate)"
        r"(\s*[\"']?\s*[:=]\s*[\"'])[^\"'<>\s]{4,}([\"'])"),
     r"\1\2*\3"),
    (re.compile(
        r"(?i)(name\s*=\s*[\"'](?:csrf[_-]?token|_token|nonce|__viewstate)"
        r"[\"'][^>]*?value\s*=\s*[\"'])[^\"']*([\"'])"),
     r"\1*\2"),
    # UUID
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "*uuid*"),
    # ISO / 常见日期时间（含时分秒的才抹，纯日期可能是内容）
    (re.compile(r"\b\d{4}[-/]\d{1,2}[-/]\d{1,2}[T ]\d{1,2}:\d{2}"
                r"(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?\b"), "*time*"),
    (re.compile(r"\b\d{1,2}:\d{2}:\d{2}\b"), "*time*"),
    # 13 位毫秒 / 10 位秒级 Unix 时间戳（以 1/2 开头，避免误伤普通长数字）
    (re.compile(r"\b[12]\d{12}\b"), "*ts*"),
    (re.compile(r"\b[12]\d{9}\b(?=\D|$)"), "*ts*"),
    # 长随机串（>=32 位 hex / base64 形态，多为 token/签名）
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "*hex*"),
)
_WHITESPACE = re.compile(r"\s+")
_TOKEN = re.compile(r"[a-z0-9_]+|[\u4e00-\u9fff]")

# 进指纹的响应头（小写名）：正文没变但这些变了也算变化
FINGERPRINT_HEADERS = ("content-type", "etag", "last-modified")


def normalize_page(body, *, strip_volatile: bool = True) -> str:
    """归一化页面正文：解码、抹易变值、压缩空白、统一小写。"""
    if body is None:
        text = ""
    elif isinstance(body, bytes):
        text = body.decode("utf-8", "replace")
    else:
        text = str(body)
    if strip_volatile:
        for pattern, repl in _VOLATILE_PATTERNS:
            text = pattern.sub(repl, text)
    return _WHITESPACE.sub(" ", text).strip().lower()


def _header_value(headers, name: str) -> str:
    if not headers:
        return ""
    try:
        items = headers.items()
    except AttributeError:
        return ""
    for key, value in items:
        if str(key).lower() == name:
            return str(value).strip()
    return ""


def page_hash(body, *, status: int = None, headers=None,
              strip_volatile: bool = True) -> str:
    """页面指纹：SHA-256(状态码 + 关键头 + 归一化正文)。"""
    parts = [str(status or "")]
    for name in FINGERPRINT_HEADERS:
        parts.append(f"{name}={_header_value(headers, name)}")
    parts.append(normalize_page(body, strip_volatile=strip_volatile))
    return hashlib.sha256("\x1f".join(parts).encode(
        "utf-8", "replace")).hexdigest()


def simhash(body, *, strip_volatile: bool = True) -> int:
    """64 位 simhash：近似页面距离小，供 near_threshold 判「没实质变化」。"""
    text = normalize_page(body, strip_volatile=strip_volatile)
    weights = [0] * 64
    for token in _TOKEN.findall(text):
        digest = int.from_bytes(
            hashlib.md5(token.encode("utf-8", "replace")).digest()[:8],
            "big")
        for bit in range(64):
            weights[bit] += 1 if (digest >> bit) & 1 else -1
    value = 0
    for bit in range(64):
        if weights[bit] > 0:
            value |= 1 << bit
    return value


def hamming(a: int, b: int) -> int:
    return bin(int(a) ^ int(b)).count("1")


def normalize_url_key(url: str) -> str:
    """URL 归一化键：scheme/host 小写、去 fragment、去默认端口。

    查询串原样保留——?id=1 与 ?id=2 是不同页面，增量不能合并。
    """
    parsed = urlparse(str(url or "").strip())
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    if (scheme, port) in (("http", 80), ("https", 443)):
        port = None
    netloc = host + (f":{port}" if port else "")
    return urlunparse((scheme, netloc, parsed.path or "/", "",
                       parsed.query, ""))


@dataclass
class PageSnapshot:
    url: str
    digest: str
    simhash: int = 0
    status: Optional[int] = None
    length: int = 0
    etag: str = ""
    last_modified: str = ""
    checked_at: float = 0.0

    @classmethod
    def from_page(cls, url, body, *, status=None, headers=None,
                  strip_volatile=True) -> "PageSnapshot":
        text = body.decode("utf-8", "replace") if isinstance(body, bytes) \
            else str(body or "")
        return cls(
            url=normalize_url_key(url),
            digest=page_hash(body, status=status, headers=headers,
                             strip_volatile=strip_volatile),
            simhash=simhash(body, strip_volatile=strip_volatile),
            status=status, length=len(text),
            etag=_header_value(headers, "etag"),
            last_modified=_header_value(headers, "last-modified"),
            checked_at=time.time(),
        )

    @classmethod
    def from_response(cls, url, resp, **kwargs) -> "PageSnapshot":
        return cls.from_page(
            url, getattr(resp, "text", "") or "",
            status=getattr(resp, "status_code", None),
            headers=getattr(resp, "headers", None), **kwargs)

    def conditional_headers(self) -> dict:
        """下次抓取时带的条件请求头（服务端可回 304 省流量）。"""
        headers = {}
        if self.etag:
            headers["If-None-Match"] = self.etag
        if self.last_modified:
            headers["If-Modified-Since"] = self.last_modified
        return headers


@dataclass
class ChangeVerdict:
    url: str
    changed: bool
    is_new: bool = False
    reason: str = ""            # new / unchanged / content / status / near-duplicate
    old_hash: str = ""
    new_hash: str = ""
    distance: Optional[int] = None    # simhash 汉明距离（有旧记录时）

    def __bool__(self) -> bool:
        return self.changed


SCHEMA = """
CREATE TABLE IF NOT EXISTS incremental_pages (
    target TEXT NOT NULL,
    url TEXT NOT NULL,
    digest TEXT NOT NULL,
    simhash INTEGER NOT NULL DEFAULT 0,
    status INTEGER,
    length INTEGER NOT NULL DEFAULT 0,
    etag TEXT,
    last_modified TEXT,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    last_changed REAL NOT NULL,
    scan_count INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (target, url)
);
"""


class IncrementalStore:
    """页面指纹库（SQLite）。线程安全。"""

    def __init__(self, path: str, *, near_threshold: int = None,
                 strip_volatile: bool = True):
        """
        near_threshold: simhash 汉明距离 <= 该值判未变（None=关闭，
        只认精确哈希）。建议 0-3，越大越容易漏掉小改动。
        """
        self.path = path
        self.near_threshold = near_threshold
        self.strip_volatile = strip_volatile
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

    # ---- 读 --------------------------------------------------------
    def get(self, target: str, url: str) -> Optional[PageSnapshot]:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM incremental_pages WHERE target=? AND url=?",
                (str(target), normalize_url_key(url))).fetchone()
        if row is None:
            return None
        return PageSnapshot(
            url=row["url"], digest=row["digest"],
            simhash=row["simhash"] & ((1 << 64) - 1), status=row["status"],
            length=row["length"], etag=row["etag"] or "",
            last_modified=row["last_modified"] or "",
            checked_at=row["last_seen"])

    def conditional_headers(self, target: str, url: str) -> dict:
        snap = self.get(target, url)
        return snap.conditional_headers() if snap else {}

    def known_urls(self, target: str) -> list:
        with self._lock:
            rows = self.conn.execute(
                "SELECT url FROM incremental_pages WHERE target=?"
                " ORDER BY url", (str(target),)).fetchall()
        return [r[0] for r in rows]

    def stats(self, target: str = None) -> dict:
        sql = "SELECT COUNT(*) FROM incremental_pages"
        params: list = []
        if target is not None:
            sql += " WHERE target=?"
            params.append(str(target))
        with self._lock:
            total = self.conn.execute(sql, params).fetchone()[0]
        return {"pages": total, "target": target}

    # ---- 比对与登记 --------------------------------------------------
    def check(self, target: str, url: str, body, *, status: int = None,
              headers=None, update: bool = True) -> ChangeVerdict:
        """比对一个页面并（默认）登记新指纹。返回 ChangeVerdict。

        update=False 时只比对不落库（先看哪些变了、测完再登记，
        避免测一半中断后把没测的页面误标已测）。
        """
        snap = PageSnapshot.from_page(
            url, body, status=status, headers=headers,
            strip_volatile=self.strip_volatile)
        old = self.get(target, url)
        if old is None:
            verdict = ChangeVerdict(url=snap.url, changed=True, is_new=True,
                                    reason="new", new_hash=snap.digest)
        elif old.digest == snap.digest:
            verdict = ChangeVerdict(url=snap.url, changed=False,
                                    reason="unchanged", old_hash=old.digest,
                                    new_hash=snap.digest, distance=0)
        else:
            distance = hamming(old.simhash, snap.simhash)
            near = (self.near_threshold is not None
                    and distance <= self.near_threshold
                    and old.status == snap.status)
            verdict = ChangeVerdict(
                url=snap.url, changed=not near,
                reason="near-duplicate" if near else (
                    "status" if old.status != snap.status else "content"),
                old_hash=old.digest, new_hash=snap.digest,
                distance=distance)
        if update:
            self.record(target, snap, changed=verdict.changed)
        return verdict

    def check_response(self, target: str, url: str, resp, **kwargs):
        """check 的 Response 便捷版；304 直接判未变。"""
        if getattr(resp, "status_code", None) == 304:
            old = self.get(target, url)
            return ChangeVerdict(
                url=normalize_url_key(url), changed=False,
                is_new=old is None, reason="not-modified",
                old_hash=old.digest if old else "",
                new_hash=old.digest if old else "", distance=0)
        return self.check(target, url, getattr(resp, "text", "") or "",
                          status=getattr(resp, "status_code", None),
                          headers=getattr(resp, "headers", None), **kwargs)

    def record(self, target: str, snap: PageSnapshot, *,
               changed: bool = True) -> None:
        now = time.time()
        # simhash 是无符号 64 位，SQLite INTEGER 是有符号，存时折算
        signed = snap.simhash - (1 << 64) if snap.simhash >= (1 << 63) \
            else snap.simhash
        with self._lock:
            self.conn.execute(
                "INSERT INTO incremental_pages(target,url,digest,simhash,"
                "status,length,etag,last_modified,first_seen,last_seen,"
                "last_changed,scan_count) VALUES(?,?,?,?,?,?,?,?,?,?,?,1)"
                " ON CONFLICT(target,url) DO UPDATE SET"
                " digest=excluded.digest, simhash=excluded.simhash,"
                " status=excluded.status, length=excluded.length,"
                " etag=excluded.etag, last_modified=excluded.last_modified,"
                " last_seen=excluded.last_seen,"
                " last_changed=CASE WHEN ? THEN excluded.last_changed"
                " ELSE incremental_pages.last_changed END,"
                " scan_count=incremental_pages.scan_count+1",
                (str(target), snap.url, snap.digest, signed, snap.status,
                 snap.length, snap.etag, snap.last_modified, now, now, now,
                 1 if changed else 0))
            self.conn.commit()

    def should_scan(self, target: str, url: str, body, **kwargs) -> bool:
        return self.check(target, url, body, **kwargs).changed

    def prune_missing(self, target: str, seen_urls: Iterable) -> list:
        """删除本轮没再出现的页面，返回被删 URL（消失也是变化信号）。"""
        seen = {normalize_url_key(u) for u in seen_urls or []}
        missing = [u for u in self.known_urls(target) if u not in seen]
        with self._lock:
            self.conn.executemany(
                "DELETE FROM incremental_pages WHERE target=? AND url=?",
                [(str(target), u) for u in missing])
            self.conn.commit()
        return missing


def filter_changed(store: IncrementalStore, target: str, pages: Iterable,
                   *, update: bool = True):
    """批量分拣页面：返回 (changed_pages, unchanged_pages)。

    pages 每项可以是 dict{url, body/text, status, headers}，
    或 (url, body) 二元组。原对象原样返回，方便调用方接着测。
    """
    changed, unchanged = [], []
    for page in pages or []:
        if isinstance(page, dict):
            url = page.get("url", "")
            body = page.get("body", page.get("text", ""))
            status, headers = page.get("status"), page.get("headers")
        else:
            url, body = page[0], page[1]
            status = headers = None
        verdict = store.check(target, url, body, status=status,
                              headers=headers, update=update)
        (changed if verdict.changed else unchanged).append(page)
    return changed, unchanged


def default_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".webscanner",
                        "incremental.db")


# ---- CLI 接入（供 main 调用） ------------------------------------------

def add_incremental_arguments(parser) -> None:
    group = parser.add_argument_group("增量扫描")
    group.add_argument("--incremental-db", metavar="PATH",
                       help="页面指纹库路径（启用增量扫描，只测变化页面）")
    group.add_argument("--incremental-near", type=int, default=None,
                       metavar="N",
                       help="simhash 距离 <=N 视为未变（默认关闭，建议 0-3）")


def apply_incremental_args(cfg, args) -> Optional[IncrementalStore]:
    path = getattr(args, "incremental_db", None)
    if not path:
        return None
    cfg.incremental_db = path
    cfg.incremental_near = getattr(args, "incremental_near", None)
    return IncrementalStore(path, near_threshold=cfg.incremental_near)


__all__ = [
    "IncrementalStore", "PageSnapshot", "ChangeVerdict", "filter_changed",
    "normalize_page", "page_hash", "simhash", "hamming",
    "normalize_url_key", "default_path",
    "add_incremental_arguments", "apply_incremental_args",
]
