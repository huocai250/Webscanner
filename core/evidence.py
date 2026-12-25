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

# --redact 时用：凭据类字段做脱敏（默认不脱敏，原样保留便于复现）。
# 此前只有「key=value」一种写法，JSON 体 {"password": "x"}、XML、
# multipart 表单、JWT、URL 内嵌口令全部漏过 --redact 直接进报告。
_SENSITIVE_KEY = (
    r"[A-Za-z0-9_-]*?(?:password|passwd|pwd|passphrase|client[_-]?secret|"
    r"secret[_-]?key|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|"
    r"session[_-]?id|credentials?|secret|token|authorization|cookie)"
    r"(?:[_-][A-Za-z0-9_-]+)?(?![A-Za-z])"
)
_MASK_RULES = (
    # 私钥块（截断到 4KB 时可能没有 END 行，一并抹到文末）
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?"
                r"(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
     "***"),
    # 凭据类请求/响应头整行
    (re.compile(r"(?im)^(authorization|proxy-authorization|cookie|set-cookie|"
                r"x-api-key|api-key|x-auth-token|x-access-token|"
                r"x-csrf-token|x-xsrf-token)\s*:\s*.+$"),
     lambda m: f"{m.group(1)}: ***"),
    # JSON：{"password": "x"} / {"token": 123456}（含转义引号）
    (re.compile(rf'(?i)("{_SENSITIVE_KEY}"\s*:\s*)"(?:\\.|[^"\\])*"'),
     lambda m: f'{m.group(1)}"***"'),
    (re.compile(rf"(?i)('{_SENSITIVE_KEY}'\s*:\s*)'(?:\\.|[^'\\])*'"),
     lambda m: f"{m.group(1)}'***'"),
    (re.compile(rf'(?i)("{_SENSITIVE_KEY}"\s*:\s*)(?:\d[\d.]*|true|false)'),
     lambda m: f"{m.group(1)}***"),
    # XML：<password>x</password>
    (re.compile(rf"(?i)(<({_SENSITIVE_KEY})>)[^<]*(</\2>)"),
     lambda m: f"{m.group(1)}***{m.group(3)}"),
    # multipart 表单字段：name="password" 空行后一行是值
    (re.compile(rf'(?i)(Content-Disposition:[^\n]*name="{_SENSITIVE_KEY}"'
                r"[^\n]*\n(?:[^\n]*\n)*?\n)[^\n]+"),
     lambda m: f"{m.group(1)}***"),
    # Authorization 方案值散落在正文里
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}"),
     lambda m: f"{m.group(1)} ***"),
    # JWT / 常见令牌前缀 / AWS AccessKeyId
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\."
                r"[A-Za-z0-9_-]{4,}\b"), "***"),
    (re.compile(r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|"
                r"github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
                r"sk-[A-Za-z0-9_-]{20,})\b"), "***"),
    # key="value" / key: 'value' 等带引号写法
    (re.compile(rf'(?i)\b({_SENSITIVE_KEY})(\s*[=:]\s*)"[^"]*"'),
     lambda m: f'{m.group(1)}{m.group(2)}"***"'),
    (re.compile(rf"(?i)\b({_SENSITIVE_KEY})(\s*[=:]\s*)'[^']*'"),
     lambda m: f"{m.group(1)}{m.group(2)}'***'"),
    # 表单/查询串/纯文本：password=x、token: x
    (re.compile(rf"(?i)\b({_SENSITIVE_KEY})(\s*[=:]\s*)([^\s&;,'\"<>]+)"),
     lambda m: f"{m.group(1)}{m.group(2)}***"),
    # URL 内嵌口令：https://user:pass@host
    (re.compile(r"(://[^/\s:@]+:)[^/\s@]+(@)"),
     lambda m: f"{m.group(1)}***{m.group(2)}"),
)


def _mask(value: str, keep: int = 6) -> str:
    value = (value or "").strip()
    if len(value) <= keep:
        return "*" * len(value) if value else ""
    return value[:keep] + "*" * min(12, max(3, len(value) - keep))


def redact(text: str) -> str:
    """脱敏凭据类字段（头/JSON/XML/表单/JWT/URL 口令）。

    只在 --redact 时调用；默认报告原样保留报文便于复现。
    """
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


def dump_request(prepared, redact_secrets: bool = False) -> str:
    """把 requests.PreparedRequest 还原成可复制的原始请求报文。

    默认原样保留 Authorization/Cookie（报告要能贴进 Burp 复现）；
    redact_secrets=True（CLI --redact）才脱敏。
    """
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
        text = _clip(header_block)
        return redact(text) if redact_secrets else text
    except Exception:                           # noqa: BLE001
        return ""


def dump_response(resp, redact_secrets: bool = False) -> str:
    """把 requests.Response 还原成原始响应报文（含状态行与响应头）。

    默认原样保留 Set-Cookie 等；redact_secrets=True 才脱敏。
    """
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
        text = _clip("\n".join(lines))
        return redact(text) if redact_secrets else text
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

    def get(self, url: str, method: str = None) -> tuple:
        """返回与 url 完全一致的那次交换 (request, response)。

        只认同请求：此前依次回落「忽略查询串」「同主机最近一次」，
        并发扫描时附到发现上的经常是别的参数点/别的模块的报文，
        贴进 Burp 复现的是另一个请求（张冠李戴）。宁可没有报文，
        不能附错报文。scheme/host 大小写与默认端口做归一化，
        path/query 必须逐字一致。
        """
        if not url:
            return "", ""
        key = _url_key(url)
        want_method = method.upper() if method else None
        with self._lock:
            items = list(self._items)
        for item_method, item_url, req, resp in reversed(items):
            if want_method and item_method != want_method:
                continue
            if _url_key(item_url) == key:
                return req, resp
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


def _url_key(url: str) -> tuple:
    """URL 归一化键：scheme/host 小写、去默认端口与 fragment。"""
    try:
        p = urlsplit(url or "")
        port = p.port
    except ValueError:
        return ("", "", url or "", "")
    scheme = (p.scheme or "").lower()
    if (scheme, port) in (("http", 80), ("https", 443)):
        port = None
    host = (p.hostname or "").lower().rstrip(".")
    netloc = f"{host}:{port}" if port else host
    return scheme, netloc, p.path or "/", p.query or ""


def attach(scanner, url: str = "") -> dict:
    """给 BaseScanner.add 用的便捷入口：只附同一次请求的报文。

    优先本线程刚发出的那次交换（并发下同 URL 多个参数点互不串），
    其次按 URL 精确反查缓冲；都不命中返回空字段，不回落同主机。
    """
    ctx = getattr(scanner, "ctx", None)
    store = getattr(ctx, "evidence", None)
    if store is None:
        return {"http_request": "", "http_response": ""}
    want = url or getattr(scanner, "target", "")
    last = getattr(getattr(ctx, "_tls", None), "last_evidence", None)
    if last and want:
        urls, req, resp = last
        if any(_url_key(u) == _url_key(want) for u in urls):
            return {"http_request": req, "http_response": resp}
    req, resp = store.get(want)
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
