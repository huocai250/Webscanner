"""HTTP 报文抓取：把「发现」与「触发它的那次请求」绑定起来。

渗透报告里最有说服力的不是一句「存在 SQL 注入」，而是能直接贴进 Burp Repeater
复现的原始请求/响应。这个模块在传输层记录最近的若干次交换，再由 ``BaseScanner.add``
按 URL 取用，最终写进 Finding、报告与 GUI 详情。

设计取舍：
- 只保留「最近 N 次」的环形缓冲，避免长时间扫描把内存吃光；
- 响应体截断到 4KB，够看清报错/回显，又不至于让报告变成几百 MB；
- 抓取失败一律静默降级（拿不到报文不应影响扫描本身）。
"""

from __future__ import annotations

import re
import threading
from urllib.parse import urlsplit

MAX_BODY = 4096
MAX_HEADER_LINES = 40
BUFFER_LIMIT = 400

# 报告要给客户看，Authorization / Cookie / 密码类参数做脱敏
_MASK_RULES = (
    (re.compile(r"(?i)^(authorization|proxy-authorization)\s*:\s*(.+)$", re.M),
     lambda m: f"{m.group(1)}: {_mask(m.group(2))}"),
    (re.compile(r"(?i)^(cookie|set-cookie)\s*:\s*(.+)$", re.M),
     lambda m: f"{m.group(1)}: {_mask(m.group(2), keep=10)}"),
    (re.compile(r"(?i)(password|passwd|pwd|token|secret|api[_-]?key)=([^&\s\"']+)"),
     lambda m: f"{m.group(1)}={_mask(m.group(2))}"),
)


def _mask(value: str, keep: int = 6) -> str:
    value = (value or "").strip()
    if len(value) <= keep:
        return "*" * len(value) if value else ""
    return value[:keep] + "*" * min(12, max(3, len(value) - keep))


def redact(text: str) -> str:
    """脱敏 Authorization / Cookie / 密码类字段。"""
    if not text:
        return ""
    for pattern, repl in _MASK_RULES:
        try:
            text = pattern.sub(repl, text)
        except Exception:                       # noqa: BLE001 - 脱敏失败不影响主流程
            continue
    return text


def _to_text(data) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return str(data)


def _clip(text: str, limit: int = MAX_BODY) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n…（已截断，原始 {len(text)} 字节）"


def dump_request(prepared) -> str:
    """把 requests.PreparedRequest 还原成可复制的原始请求报文。"""
    if prepared is None:
        return ""
    try:
        parts = urlsplit(prepared.url or "")
        path = prepared.path_url or "/"
        lines = [f"{prepared.method or 'GET'} {path} HTTP/1.1"]
        lines.append(f"Host: {parts.netloc}")
        for key, value in (prepared.headers or {}).items():
            if key.lower() in ("host", "content-length"):
                continue
            lines.append(f"{key}: {value}")
        body = _to_text(prepared.body)
        if body:
            if "content-length" not in {k.lower() for k in (prepared.headers or {})}:
                lines.append(f"Content-Length: {len(body.encode('utf-8', 'replace'))}")
            lines.append("")
            lines.append(body)
        header_block = "\n".join(lines[:MAX_HEADER_LINES] + (
            ["…（请求头过多，已省略）"] if len(lines) > MAX_HEADER_LINES else []))
        return redact(_clip(header_block))
    except Exception:                           # noqa: BLE001
        return ""


def dump_response(resp) -> str:
    """把 requests.Response 还原成原始响应报文（含状态行与响应头）。"""
    if resp is None:
        return ""
    try:
        lines = [f"HTTP/1.1 {resp.status_code} {resp.reason or ''}".rstrip()]
        try:
            raw_headers = list(resp.raw.headers.items()) if resp.raw is not None else []
        except Exception:                       # noqa: BLE001
            raw_headers = []
        items = raw_headers or list((resp.headers or {}).items())
        for key, value in items[:MAX_HEADER_LINES]:
            lines.append(f"{key}: {value}")
        if len(items) > MAX_HEADER_LINES:
            lines.append("…（响应头过多，已省略）")
        body = _to_text(getattr(resp, "content", b""))
        if body:
            lines.append("")
            lines.append(body)
        return redact(_clip("\n".join(lines)))
    except Exception:                           # noqa: BLE001
        return ""


class EvidenceStore:
    """线程安全的「最近 N 次 HTTP 交换」缓冲，按 URL 反查。"""

    def __init__(self, limit: int = BUFFER_LIMIT):
        self._limit = max(20, int(limit))
        self._items = []                        # [(method, url, request, response)]
        self._lock = threading.Lock()

    def record(self, method: str, url: str, request: str, response: str) -> None:
        if not url or not (request or response):
            return
        with self._lock:
            self._items.append((method.upper(), url, request, response))
            if len(self._items) > self._limit:
                del self._items[: len(self._items) - self._limit]

    def get(self, url: str) -> tuple:
        """返回 (request, response)，找不到返回 ("", "")。"""
        if not url:
            return "", ""
        with self._lock:
            items = list(self._items)
        if not items:
            return "", ""

        # 1) URL 完全一致（取最近一次）
        for method, item_url, req, resp in reversed(items):
            if item_url == url:
                return req, resp

        # 2) 忽略查询串后一致
        base = url.split("?", 1)[0]
        if base != url:
            for method, item_url, req, resp in reversed(items):
                if item_url.split("?", 1)[0] == base:
                    return req, resp

        # 3) 同主机最近一次（很多模块用 self.target 上报，而证据来自更深一层的 URL）
        try:
            host = urlsplit(url).netloc.lower()
        except ValueError:
            host = ""
        if host:
            for method, item_url, req, resp in reversed(items):
                try:
                    if urlsplit(item_url).netloc.lower() == host:
                        return req, resp
                except ValueError:
                    continue
        return "", ""

    def last(self) -> tuple:
        with self._lock:
            if not self._items:
                return "", ""
            _, _, req, resp = self._items[-1]
            return req, resp

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


def attach(scanner, url: str = "") -> dict:
    """给 BaseScanner.add 用的便捷入口：取不到就返回空字段。"""
    store = getattr(getattr(scanner, "ctx", None), "evidence", None)
    if store is None:
        return {"http_request": "", "http_response": ""}
    req, resp = store.get(url or getattr(scanner, "target", ""))
    if not req and not resp:
        return {"http_request": "", "http_response": ""}
    return {"http_request": req, "http_response": resp}


def preview(request: str, response: str, width: int = 100) -> str:
    """终端里的一行摘要：请求行 + 状态行。"""
    first = (request or "").splitlines()[:1]
    status = (response or "").splitlines()[:1]
    req_line = first[0] if first else ""
    status_line = status[0] if status else ""
    if len(req_line) > width:
        req_line = req_line[:width] + "…"
    return " › ".join(x for x in (req_line, status_line) if x)


__all__ = ["EvidenceStore", "dump_request", "dump_response", "attach",
           "redact", "preview", "MAX_BODY"]
