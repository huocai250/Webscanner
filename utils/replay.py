"""
请求重放（功能 14）：从报告/发现里取出原始请求，重发验证是否仍存在。

报告里的发现附带触发它的原始请求报文（``http.request``），但此前
只能人工贴进 Burp Repeater 复现。本模块把这一步自动化：

- ``extract_requests(report)``：从 JSON 报告 dict / findings 列表 /
  单条发现 / Finding 对象里提取可重放请求。优先用原始报文
  （方法/头/体全保留），没有报文时退化为对发现 URL 发 GET；
- ``replay(req, sender=...)``：重发并给出判定。sender 可注入
  （测试用 mock，不发真实请求）；默认用 requests 会话发送，
  **不跟随重定向**（3xx 本身就是信号），可配作用域主机白名单，
  白名单外的请求拒绝发送（防拿着旧报告误打别的系统）；
- 判定口径克制：证据串在新响应里再现 / 状态码与原响应一致 →
  ``confirmed``；能通但无证据复现 → ``reachable``（不冒充确认）；
  404/410 → ``not_reproduced``；发送失败 → ``error``。

命令行（独立可用，不依赖 main 接入）::

    python -m utils.replay report.json --list          # 只列不发
    python -m utils.replay report.json --index 0 --dry-run
    python -m utils.replay report.json --severity HIGH # 重发高危及以上
    python -m utils.replay report.json --allow-host example.com

main 接入可用 ``add_replay_arguments`` / ``handle_replay_args``。

Author: 火柴 | GitHub: huocai250
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional
from urllib.parse import urlparse

# 重放时不原样带上的头：由 requests 按新请求重算 / 连接级头
HOP_HEADERS = frozenset({
    "host", "content-length", "connection", "keep-alive",
    "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade",
})
AUTH_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization",
                          "x-api-key", "x-auth-token"})
SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_STATUS_LINE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})")
_REQUEST_LINE = re.compile(r"^([A-Za-z]+)\s+(\S+)\s+HTTP/\d(?:\.\d)?\s*$")


@dataclass
class ReplayRequest:
    method: str
    url: str
    headers: dict = field(default_factory=dict)
    body: str = ""
    # 来源发现的上下文（判定与报告用）
    category: str = ""
    detail: str = ""
    severity: str = ""
    evidence: str = ""
    expected_status: Optional[int] = None
    source: str = "raw"          # raw=原始报文 / url=只有 URL 退化 GET
    index: int = -1

    def to_dict(self, *, redact: bool = True) -> dict:
        headers = {}
        for key, value in (self.headers or {}).items():
            headers[key] = "***" if redact and key.lower() in AUTH_HEADERS \
                else value
        return {
            "index": self.index, "method": self.method, "url": self.url,
            "headers": headers, "body": self.body,
            "category": self.category, "detail": self.detail,
            "severity": self.severity, "source": self.source,
            "expected_status": self.expected_status,
        }


@dataclass
class ReplayResult:
    request: ReplayRequest
    verdict: str                 # confirmed/reachable/not_reproduced/error/blocked/dry-run
    status: Optional[int] = None
    length: int = 0
    elapsed_ms: Optional[float] = None
    evidence_found: bool = False
    status_matched: bool = False
    error: str = ""
    body_snippet: str = ""
    headers: dict = field(default_factory=dict)

    def to_dict(self, *, redact: bool = True) -> dict:
        return {
            "request": self.request.to_dict(redact=redact),
            "verdict": self.verdict, "status": self.status,
            "length": self.length, "elapsed_ms": self.elapsed_ms,
            "evidence_found": self.evidence_found,
            "status_matched": self.status_matched,
            "error": self.error, "body_snippet": self.body_snippet[:500],
        }


def parse_raw_http_request(text: str, *, base_url: str = "",
                           scheme: str = "http") -> Optional[ReplayRequest]:
    """解析原始请求报文（报告 http.request 的格式）。

    请求行可以是 ``GET /path HTTP/1.1`` + Host 头，也可以是
    ``GET http://host/path HTTP/1.1`` 绝对形式；报文被截断
    （证据缓冲上限）时按现有内容尽力解析，解析不了返回 None。
    """
    if not text or not str(text).strip():
        return None
    text = str(text).replace("\r\n", "\n").replace("\r", "\n")
    head, _, body = text.partition("\n\n")
    lines = [ln for ln in head.split("\n") if ln.strip()]
    if not lines:
        return None
    match = _REQUEST_LINE.match(lines[0].strip())
    if not match:
        return None
    method, target = match.group(1).upper(), match.group(2)
    headers: dict = {}
    for line in lines[1:]:
        if line.startswith("…"):            # 证据截断标记行
            continue
        name, sep, value = line.partition(":")
        if sep and name.strip():
            headers[name.strip()] = value.strip()
    if target.lower().startswith(("http://", "https://")):
        url = target
    else:
        host = ""
        for key, value in headers.items():
            if key.lower() == "host":
                host = value
                break
        if host:
            url = f"{scheme}://{host}{target}"
        elif base_url:
            from urllib.parse import urljoin
            url = urljoin(base_url, target)
        else:
            return None
    clean = {k: v for k, v in headers.items()
             if k.lower() not in HOP_HEADERS}
    return ReplayRequest(method=method, url=url, headers=clean,
                         body=body, source="raw")


def _expected_status(finding: dict) -> Optional[int]:
    http = finding.get("http") or {}
    raw = http.get("response") or finding.get("http_response") or ""
    match = _STATUS_LINE.match(str(raw).lstrip())
    return int(match.group(1)) if match else None


def _finding_to_request(finding, index: int, *, base_url: str = "",
                        scheme: str = "http") -> Optional[ReplayRequest]:
    if finding is None:
        return None
    if not isinstance(finding, dict):
        # Finding 对象或同形对象
        finding = {
            "category": getattr(finding, "category", ""),
            "severity": getattr(finding, "severity", ""),
            "detail": getattr(finding, "detail", ""),
            "evidence": getattr(finding, "evidence", ""),
            "url": getattr(finding, "url", ""),
            "http": {"request": getattr(finding, "http_request", ""),
                     "response": getattr(finding, "http_response", "")},
        }
    http = finding.get("http") or {}
    raw = (http.get("request") or finding.get("http_request")
           or finding.get("request") or "")
    req = parse_raw_http_request(raw, base_url=base_url or finding.get("url", ""),
                                 scheme=scheme) if raw else None
    if req is None:
        # 显式 method/url/headers/body 形态
        url = finding.get("url") or ""
        if url:
            req = ReplayRequest(
                method=str(finding.get("method") or "GET").upper(),
                url=url,
                headers={k: v for k, v in (finding.get("headers") or {}).items()
                         if k.lower() not in HOP_HEADERS},
                body=str(finding.get("body") or finding.get("data") or ""),
                source="url" if not finding.get("method") else "raw")
    if req is None:
        return None
    req.category = str(finding.get("category") or "")
    req.detail = str(finding.get("detail") or "")
    req.severity = str(finding.get("severity") or "").upper()
    req.evidence = str(finding.get("evidence") or "")
    req.expected_status = _expected_status(finding)
    req.index = index
    return req


def extract_requests(report, *, base_url: str = "",
                     scheme: str = "http") -> list:
    """从报告/发现集合提取可重放请求列表。

    report 可以是：JSON 报告 dict（findings/aggregated）、发现
    dict 列表、单条发现 dict、Finding 对象列表、ScanResult。
    aggregated 条目只有 urls 列表时取第一个 URL 退化 GET。
    """
    findings: list = []
    if report is None:
        return []
    if hasattr(report, "findings"):                    # ScanResult
        findings = list(report.findings)
        base_url = base_url or getattr(report, "target", "")
    elif isinstance(report, dict):
        meta = report.get("meta") or {}
        base_url = base_url or meta.get("target", "")
        if isinstance(report.get("findings"), list):
            findings = report["findings"]
        elif isinstance(report.get("aggregated"), list):
            findings = []
            for item in report["aggregated"]:
                item = dict(item)
                if not item.get("url") and item.get("urls"):
                    item["url"] = item["urls"][0]
                findings.append(item)
        else:
            findings = [report]                        # 单条发现
    elif isinstance(report, (list, tuple)):
        findings = list(report)
    else:
        findings = [report]
    if base_url and "://" in base_url:
        scheme = urlparse(base_url).scheme or scheme
    out = []
    for i, finding in enumerate(findings):
        req = _finding_to_request(finding, i, base_url=base_url,
                                  scheme=scheme)
        if req is not None:
            out.append(req)
    return out


def load_report(path: str):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_requests(path: str, **kwargs) -> list:
    return extract_requests(load_report(path), **kwargs)


# ---- 发送与判定 --------------------------------------------------------

def _default_sender(req: ReplayRequest, *, timeout: float, verify: bool,
                    allow_redirects: bool, proxies=None):
    """默认发送器：requests 会话，不跟随重定向（除非显式要求）。"""
    import requests
    session = requests.Session()
    try:
        return session.request(
            req.method, req.url, headers=req.headers or None,
            data=req.body.encode("utf-8", "replace") if req.body else None,
            timeout=timeout, verify=verify,
            allow_redirects=allow_redirects, proxies=proxies)
    finally:
        session.close()


def _evidence_needle(evidence: str) -> str:
    """从证据文本里挑可复查的针：取最长的一行（截断到 120 字）。

    证据常是「参数 id 报错: You have an error in your SQL syntax…」
    这类说明+原文，整串不可能在响应里原样出现；过短的针（<8 字）
    误命中率太高，不用。
    """
    lines = [ln.strip() for ln in str(evidence or "").splitlines()
             if len(ln.strip()) >= 8]
    if not lines:
        text = str(evidence or "").strip()
        return text[:120] if len(text) >= 8 else ""
    return max(lines, key=len)[:120]


def replay(req: ReplayRequest, *, sender: Callable = None,
           timeout: float = 10.0, verify: bool = False,
           allow_redirects: bool = False, allowed_hosts: Iterable = None,
           strip_auth: bool = False, dry_run: bool = False,
           proxies=None) -> ReplayResult:
    """重发一条请求并判定。

    sender(req) -> 响应对象（status_code/text/headers）或 dict
    {status/status_code, text/body, headers}；抛异常记 error。
    allowed_hosts 非空时，目标主机不在白名单内直接 blocked 不发送。
    """
    if strip_auth:
        req = ReplayRequest(
            **{**req.__dict__,
               "headers": {k: v for k, v in req.headers.items()
                           if k.lower() not in AUTH_HEADERS}})
    if allowed_hosts:
        host = (urlparse(req.url).hostname or "").lower()
        allowed = {str(h).lower().lstrip("*.") for h in allowed_hosts}
        if not any(host == h or host.endswith("." + h) for h in allowed):
            return ReplayResult(request=req, verdict="blocked",
                                error=f"主机 {host} 不在重放白名单内")
    if dry_run:
        return ReplayResult(request=req, verdict="dry-run")
    started = time.monotonic()
    try:
        if sender is not None:
            resp = sender(req)
        else:
            resp = _default_sender(req, timeout=timeout, verify=verify,
                                   allow_redirects=allow_redirects,
                                   proxies=proxies)
    except Exception as exc:                           # noqa: BLE001
        return ReplayResult(request=req, verdict="error",
                            elapsed_ms=(time.monotonic() - started) * 1000,
                            error=f"{type(exc).__name__}: {exc}"[:300])
    elapsed = (time.monotonic() - started) * 1000
    if isinstance(resp, dict):
        status = resp.get("status", resp.get("status_code"))
        body = resp.get("text", resp.get("body", "")) or ""
        headers = resp.get("headers") or {}
    else:
        status = getattr(resp, "status_code", None)
        body = getattr(resp, "text", "") or ""
        headers = dict(getattr(resp, "headers", {}) or {})
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    needle = _evidence_needle(req.evidence)
    evidence_found = bool(needle) and needle.lower() in body.lower()
    status_matched = bool(req.expected_status and status == req.expected_status)
    if status in (404, 410) and not evidence_found:
        verdict = "not_reproduced"
    elif evidence_found or status_matched:
        verdict = "confirmed"
    elif status is not None and status < 500:
        verdict = "reachable"
    else:
        verdict = "not_reproduced"
    return ReplayResult(
        request=req, verdict=verdict, status=status, length=len(body),
        elapsed_ms=elapsed, evidence_found=evidence_found,
        status_matched=status_matched, body_snippet=body[:500],
        headers={str(k): str(v) for k, v in headers.items()})


def replay_requests(requests_list: Iterable, *, min_severity: str = None,
                    indexes: Iterable = None, limit: int = None,
                    delay: float = 0.0, **kwargs) -> list:
    """批量重放（可按等级/下标筛选）。kwargs 透传 replay()。"""
    selected = list(requests_list or [])
    if indexes is not None:
        wanted = {int(i) for i in indexes}
        selected = [r for r in selected if r.index in wanted]
    if min_severity:
        floor = SEVERITY_ORDER.get(str(min_severity).upper(), 0)
        selected = [r for r in selected
                    if SEVERITY_ORDER.get(r.severity, 0) >= floor]
    if limit:
        selected = selected[:int(limit)]
    results = []
    for i, req in enumerate(selected):
        if delay and i:
            time.sleep(delay)
        results.append(replay(req, **kwargs))
    return results


def replay_report(report_or_path, **kwargs) -> list:
    """一站式：报告 dict / 报告文件路径 -> 重放结果列表。"""
    if isinstance(report_or_path, str):
        requests_list = load_requests(report_or_path)
    else:
        requests_list = extract_requests(report_or_path)
    return replay_requests(requests_list, **kwargs)


def summarize(results: Iterable) -> dict:
    counts: dict = {}
    for result in results or []:
        counts[result.verdict] = counts.get(result.verdict, 0) + 1
    return {"total": sum(counts.values()), "verdicts": counts}


# ---- CLI 接入（供 main 调用，也可 python -m utils.replay） ---------------

def add_replay_arguments(parser) -> None:
    group = parser.add_argument_group("请求重放")
    group.add_argument("--replay", metavar="REPORT_JSON",
                       help="从 JSON 报告重放发现请求验证是否仍存在")
    group.add_argument("--replay-index", metavar="N", action="append",
                       type=int, help="只重放指定下标的发现（可重复）")
    group.add_argument("--replay-severity", metavar="LEVEL",
                       help="只重放该等级及以上（LOW/MEDIUM/HIGH/CRITICAL）")
    group.add_argument("--replay-dry-run", action="store_true",
                       help="只列出将重放的请求，不发送")


def handle_replay_args(args, *, sender: Callable = None, out=print) -> int:
    """main 接入点：给了 --replay 就执行并返回退出码，否则返回 -1。"""
    report_path = getattr(args, "replay", None)
    if not report_path:
        return -1
    requests_list = load_requests(report_path)
    results = replay_requests(
        requests_list, indexes=getattr(args, "replay_index", None),
        min_severity=getattr(args, "replay_severity", None),
        sender=sender, dry_run=bool(getattr(args, "replay_dry_run", False)))
    for result in results:
        req = result.request
        out(f"[{req.index}] {req.severity or '-'} {req.category} "
            f"{req.method} {req.url} -> {result.verdict}"
            + (f" (HTTP {result.status})" if result.status else "")
            + (f" {result.error}" if result.error else ""))
    summary = summarize(results)
    out(f"重放汇总: {summary['total']} 条 {summary['verdicts']}")
    return 0


def main(argv=None, *, sender: Callable = None, out=print) -> int:
    import argparse
    parser = argparse.ArgumentParser(
        prog="python -m utils.replay",
        description="从 JSON 报告重放发现请求，验证问题是否仍存在"
                    "（仅对已授权目标使用）")
    parser.add_argument("report", help="JSON 报告路径")
    parser.add_argument("--list", action="store_true",
                        help="只列出可重放请求，不发送")
    parser.add_argument("--index", type=int, action="append",
                        help="只重放指定下标（可重复）")
    parser.add_argument("--severity", help="只重放该等级及以上")
    parser.add_argument("--dry-run", action="store_true",
                        help="演练模式：不发送")
    parser.add_argument("--allow-host", action="append", default=None,
                        help="重放主机白名单（可重复，含子域）")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--strip-auth", action="store_true",
                        help="重放时剥掉 Cookie/Authorization 等身份头")
    parser.add_argument("--json", action="store_true",
                        help="以 JSON 输出结果（身份头脱敏）")
    args = parser.parse_args(argv)

    requests_list = load_requests(args.report)
    if args.list or args.dry_run:
        selected = replay_requests(
            requests_list, indexes=args.index, min_severity=args.severity,
            dry_run=True)
        for result in selected:
            req = result.request
            out(f"[{req.index}] {req.severity or '-'} {req.category} "
                f"{req.method} {req.url} (来源 {req.source})")
        out(f"共 {len(selected)} 条可重放请求（未发送）")
        return 0
    results = replay_requests(
        requests_list, indexes=args.index, min_severity=args.severity,
        sender=sender, timeout=args.timeout,
        allowed_hosts=args.allow_host, strip_auth=args.strip_auth)
    if args.json:
        out(json.dumps([r.to_dict() for r in results],
                       ensure_ascii=False, indent=2))
    else:
        for result in results:
            req = result.request
            out(f"[{req.index}] {req.severity or '-'} {req.category} "
                f"{req.method} {req.url} -> {result.verdict}"
                + (f" (HTTP {result.status})" if result.status else "")
                + (f" {result.error}" if result.error else ""))
        out(f"重放汇总: {summarize(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

__all__ = [
    "ReplayRequest", "ReplayResult", "parse_raw_http_request",
    "extract_requests", "load_report", "load_requests",
    "replay", "replay_requests", "replay_report", "summarize",
    "add_replay_arguments", "handle_replay_args", "main",
]
