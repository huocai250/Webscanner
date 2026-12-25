"""Webhook 通知：钉钉 / 飞书 / 企业微信 / 通用 webhook。

用法::

    from utils.webhook import notify_scan_result, send_webhook

    # 扫描完成通知（真实发送走标准库 urllib）
    notify_scan_result(url, result, channel="dingtalk", secret="SEC...")
    notify_scan_result(url, result, channel="feishu")

    # 只拼 payload 不发送（预览/测试）
    send_webhook(url, channel="generic", title="t", text="x", dry_run=True)

约定：
- 发送层可注入 ``poster(url, payload, headers, timeout)``，测试一律
  mock，绝不发真实请求；默认 poster 用 urllib，零第三方依赖。
- 钉钉加签：timestamp + HMAC-SHA256(secret) 拼到 URL query；
  飞书加签：timestamp/sign 放进 payload。
- 返回 dict 而非抛错：{"ok", "channel", "status", "payload",
  "response", "error", "dry_run"}，便于监控回调里直接判断。
- 文案只带汇总 + 前 N 条发现标题，不带证据原文/报文，避免把
  凭据类内容推到群聊里。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

CHANNELS = ("dingtalk", "feishu", "wecom", "generic")
_ALIASES = {"dingtalk": "dingtalk", "ding": "dingtalk", "钉钉": "dingtalk",
            "feishu": "feishu", "lark": "feishu", "飞书": "feishu",
            "wecom": "wecom", "wechat": "wecom", "企业微信": "wecom",
            "generic": "generic", "webhook": "generic", "通用": "generic"}
_SEV_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
MAX_TEXT = 4000
MAX_FINDINGS_IN_MSG = 10


def normalize_channel(channel=None) -> str:
    ch = _ALIASES.get(str(channel or "generic").strip().lower())
    if ch is None:
        raise ValueError(f"不支持的 webhook 渠道: {channel!r}"
                         f"（支持 {', '.join(CHANNELS)}）")
    return ch


def _validate_url(url: str) -> str:
    url = str(url or "").strip()
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"webhook URL 不合法（需 http/https）: {url!r}")
    return url


# ---------------------------------------------------------------- 签名
def sign_dingtalk(secret: str, timestamp_ms: int = None) -> tuple:
    """钉钉加签，返回 (timestamp_ms, urlencoded_sign)。"""
    ts = int(timestamp_ms if timestamp_ms is not None else time.time() * 1000)
    string_to_sign = f"{ts}\n{secret}".encode("utf-8")
    digest = hmac.new(str(secret).encode("utf-8"), string_to_sign,
                      hashlib.sha256).digest()
    sign = urllib.parse.quote_plus(base64.b64encode(digest).decode())
    return ts, sign


def signed_dingtalk_url(url: str, secret: str, timestamp_ms: int = None) -> str:
    ts, sign = sign_dingtalk(secret, timestamp_ms)
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}timestamp={ts}&sign={sign}"


def sign_feishu(secret: str, timestamp: int = None) -> tuple:
    """飞书加签，返回 (timestamp_seconds, sign)。"""
    ts = int(timestamp if timestamp is not None else time.time())
    string_to_sign = f"{ts}\n{secret}".encode("utf-8")
    digest = hmac.new(string_to_sign, b"", hashlib.sha256).digest()
    return ts, base64.b64encode(digest).decode()


# ---------------------------------------------------------------- payload
def _clip(text: str, limit: int = MAX_TEXT) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[:limit] + "\n…（已截断）"


def build_payload(channel, title: str, text: str, at_mobiles=None,
                  at_all: bool = False, secret: str = None,
                  timestamp=None) -> dict:
    """按渠道拼 payload（不发送）。飞书带 secret 时自动加 timestamp/sign。"""
    ch = normalize_channel(channel)
    title, text = str(title or "Webscanner 通知"), _clip(text)
    if ch == "dingtalk":
        payload = {"msgtype": "markdown",
                   "markdown": {"title": title, "text": text}}
        if at_mobiles or at_all:
            payload["at"] = {"atMobiles": [str(m) for m in (at_mobiles or [])],
                             "isAtAll": bool(at_all)}
        return payload
    if ch == "wecom":
        return {"msgtype": "markdown",
                "markdown": {"content": _clip(f"**{title}**\n{text}")}}
    if ch == "feishu":
        payload = {
            "msg_type": "interactive",
            "card": {
                "header": {"title": {"tag": "plain_text", "content": title},
                           "template": "red"},
                "elements": [{"tag": "markdown", "content": text}],
            },
        }
        if secret:
            ts, sign = sign_feishu(secret, timestamp)
            payload["timestamp"] = str(ts)
            payload["sign"] = sign
        return payload
    return {"title": title, "text": text,
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "source": "Webscanner"}


def _finding_dict(f) -> dict:
    if isinstance(f, dict):
        return {"category": f.get("category", ""),
                "severity": str(f.get("severity", "INFO")).upper(),
                "detail": f.get("detail", ""), "url": f.get("url", "")}
    return {"category": getattr(f, "category", ""),
            "severity": str(getattr(f, "severity", "INFO")).upper(),
            "detail": getattr(f, "detail", ""), "url": getattr(f, "url", "")}


def summarize_result(result, findings=None, min_severity: str = "INFO") -> dict:
    """扫描结果 → 通知用汇总（标题/正文/计数）。findings 给定时以它为准
    （监控场景只报新增）。"""
    if findings is None:
        if isinstance(result, dict):
            findings = result.get("findings", []) or []
            target = result.get("target", "")
            score = result.get("risk_score")
            grade = result.get("risk_grade", "")
        else:
            findings = getattr(result, "findings", []) or []
            target = getattr(result, "target", "")
            score = result.risk_score() if hasattr(result, "risk_score") else None
            grade = result.risk_grade() if hasattr(result, "risk_grade") else ""
    else:
        target = result if isinstance(result, str) else getattr(
            result, "target", "")
        score = grade = None
        if hasattr(result, "risk_score"):
            score, grade = result.risk_score(), result.risk_grade()
    floor = _SEV_RANK.get(str(min_severity).upper(), 0)
    items = [d for d in (_finding_dict(f) for f in findings)
             if _SEV_RANK.get(d["severity"], 0) >= floor]
    items.sort(key=lambda d: -_SEV_RANK.get(d["severity"], 0))
    counts = {sev: 0 for sev in _SEV_RANK}
    for d in items:
        counts[d["severity"]] = counts.get(d["severity"], 0) + 1
    title = f"Webscanner 扫描完成：{target}" if target else "Webscanner 扫描完成"
    lines = [f"**目标**: {target or '-'}"]
    if score is not None:
        lines.append(f"**风险评分**: {score}/100（{grade}）")
    lines.append("**发现**: " + " · ".join(
        f"{sev} {counts[sev]}" for sev in
        ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")))
    for d in items[:MAX_FINDINGS_IN_MSG]:
        line = f"- [{d['severity']}] [{d['category']}] {d['detail']}"
        if d["url"]:
            line += f" ({d['url']})"
        lines.append(line)
    if len(items) > MAX_FINDINGS_IN_MSG:
        lines.append(f"- …其余 {len(items) - MAX_FINDINGS_IN_MSG} 条见报告")
    if not items:
        lines.append("未发现达到通知门槛的问题。")
    return {"title": title, "text": "\n".join(lines), "target": target,
            "counts": counts, "findings": items, "score": score,
            "grade": grade}


# ---------------------------------------------------------------- 发送
def _default_poster(url: str, payload: dict, headers: dict, timeout: float):
    """默认发送实现（urllib）。返回 (status, response_text)。"""
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def send_webhook(url: str, channel="generic", title: str = "",
                 text: str = "", secret: str = None, at_mobiles=None,
                 at_all: bool = False, timeout: float = 10,
                 poster=None, dry_run: bool = False,
                 timestamp=None) -> dict:
    """发送一条 webhook 通知。poster 可注入（测试 mock）；dry_run 只拼不发。"""
    ch = normalize_channel(channel)
    url = _validate_url(url)
    payload = build_payload(ch, title, text, at_mobiles=at_mobiles,
                            at_all=at_all,
                            secret=secret if ch == "feishu" else None,
                            timestamp=timestamp)
    send_url = url
    if ch == "dingtalk" and secret:
        send_url = signed_dingtalk_url(
            url, secret,
            timestamp_ms=int(timestamp) if timestamp is not None else None)
    result = {"ok": False, "channel": ch, "status": None, "payload": payload,
              "url": send_url, "response": "", "error": "",
              "dry_run": bool(dry_run)}
    if dry_run:
        result["ok"] = True
        return result
    headers = {"Content-Type": "application/json; charset=utf-8",
               "User-Agent": "Webscanner-Webhook"}
    try:
        status, body = (poster or _default_poster)(
            send_url, payload, headers, timeout)
    except Exception as exc:                             # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
    result["status"] = status
    result["response"] = str(body or "")[:500]
    result["ok"] = status is not None and 200 <= int(status) < 300
    if not result["ok"]:
        result["error"] = f"HTTP {status}"
    return result


def notify_scan_result(url: str, result, channel="generic", secret: str = None,
                       findings=None, min_severity: str = "INFO",
                       title: str = None, **kwargs) -> dict:
    """扫描完成/新增发现通知：拼汇总文案后发送（kwargs 透传 send_webhook）。"""
    summary = summarize_result(result, findings=findings,
                               min_severity=min_severity)
    return send_webhook(url, channel=channel,
                        title=title or summary["title"],
                        text=summary["text"], secret=secret, **kwargs)


def notify_new_findings(url: str, target: str, new_findings,
                        channel="generic", **kwargs) -> dict:
    """监控新增告警专用：只报新增发现（配合 core.monitor on_new）。"""
    return notify_scan_result(
        url, target, channel=channel, findings=new_findings,
        title=f"Webscanner 新增发现告警：{target}", **kwargs)


__all__ = ["CHANNELS", "normalize_channel", "sign_dingtalk",
           "signed_dingtalk_url", "sign_feishu", "build_payload",
           "summarize_result", "send_webhook", "notify_scan_result",
           "notify_new_findings"]
