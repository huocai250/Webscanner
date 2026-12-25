"""Burp Suite 联动：导入流量 / 问题，导出发现。

支持两种 Burp 导出的 XML：

1. Proxy 历史 / Site map（``<items><item>…``）：每条含 url/host/port/
   protocol/method/path/request(base64)/response(base64)/status。
   导入后可拿到去重 URL 列表与原始报文，直接喂给扫描器当种子。
2. Scanner 问题（``<issues><issue>…``）：name/host/path/severity/
   confidence/issueDetail/remediationBackground/requestresponse。
   可转换成 Finding 形态并入 ScanResult。

导出：把本工具的发现写成 Burp ``<issues>`` XML，Burp 里
Target → Issue definitions / 导入问题即可查看；严重程度映射
CRITICAL/HIGH→High、MEDIUM→Medium、LOW→Low、INFO→Information，
置信度 确认→Certain、疑似→Tentative、信息→Tentative。

安全：解析前拒绝 DOCTYPE/ENTITY（防 XXE 与 billion-laughs），
只用标准库 xml.etree；不联网。
"""
from __future__ import annotations

import base64
import os
import re
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

_SEV_TO_BURP = {"CRITICAL": "High", "HIGH": "High", "MEDIUM": "Medium",
                "LOW": "Low", "INFO": "Information"}
_SEV_FROM_BURP = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW",
                  "information": "INFO", "info": "INFO"}
_CONF_TO_BURP = {"确认": "Certain", "疑似": "Tentative", "信息": "Tentative"}
_CONF_FROM_BURP = {"certain": "确认", "firm": "疑似", "tentative": "疑似"}


@dataclass
class BurpItem:
    """一条 Burp 流量记录。"""
    url: str = ""
    host: str = ""
    port: int = 0
    protocol: str = ""
    method: str = ""
    path: str = ""
    status: int = 0
    request: str = ""
    response: str = ""
    mimetype: str = ""
    comment: str = ""
    time: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class BurpIssue:
    """一条 Burp Scanner 问题。"""
    name: str = ""
    host: str = ""
    path: str = ""
    location: str = ""
    severity: str = "Information"
    confidence: str = "Tentative"
    detail: str = ""
    background: str = ""
    remediation: str = ""
    request: str = ""
    response: str = ""
    serial_number: str = ""
    type_id: str = ""

    @property
    def url(self) -> str:
        if self.location and self.location.startswith(("http://", "https://")):
            return self.location.split(" [")[0].strip()
        host = self.host.rstrip("/")
        if host and not host.startswith(("http://", "https://")):
            host = "http://" + host
        return host + (self.path or "")

    def to_dict(self) -> dict:
        d = asdict(self)
        d["url"] = self.url
        return d

    def to_finding_kwargs(self) -> dict:
        """转成 ScanResult.add(**kwargs) 可直接吃的形态。"""
        return {
            "category": self.name or "信息收集",
            "severity": _SEV_FROM_BURP.get(self.severity.strip().lower(), "INFO"),
            "detail": self.detail or self.name,
            "evidence": self.background[:300],
            "url": self.url,
            "confidence": _CONF_FROM_BURP.get(
                self.confidence.strip().lower(), "疑似"),
            "http_request": self.request,
            "http_response": self.response,
        }


def _read_source(source) -> bytes:
    """source 可以是文件路径、XML 字符串或 bytes。"""
    if isinstance(source, bytes):
        return source
    text = str(source)
    if "<" not in text[:200] and os.path.isfile(text):
        with open(text, "rb") as fh:
            return fh.read()
    return text.encode("utf-8")


def _parse_xml(source) -> ET.Element:
    data = _read_source(source)
    head = data[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in data.lower():
        raise ValueError("拒绝解析带 DOCTYPE/ENTITY 的 XML（防 XXE）")
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise ValueError(f"Burp XML 解析失败: {exc}") from exc


def _text(elem, tag: str) -> str:
    child = elem.find(tag) if elem is not None else None
    return (child.text or "").strip() if child is not None else ""


def _decode_payload(elem) -> str:
    """request/response 节点：base64="true" 时解码，否则原样文本。"""
    if elem is None or elem.text is None:
        return ""
    raw = elem.text.strip()
    if (elem.get("base64") or "").lower() == "true":
        try:
            return base64.b64decode(raw, validate=False).decode(
                "utf-8", "replace")
        except Exception:                                # noqa: BLE001
            return ""
    return elem.text


def _int(value, default=0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _parse_item(elem) -> BurpItem:
    host_elem = elem.find("host")
    host = (host_elem.text or "").strip() if host_elem is not None else ""
    protocol = _text(elem, "protocol")
    port = _int(_text(elem, "port"))
    path = _text(elem, "path")
    url = _text(elem, "url")
    if not url and host:
        default_port = 443 if protocol == "https" else 80
        netloc = host if not port or port == default_port else f"{host}:{port}"
        url = f"{protocol or 'http'}://{netloc}{path or '/'}"
    request = _decode_payload(elem.find("request"))
    method = _text(elem, "method")
    if not method and request:
        method = request.split(" ", 1)[0].strip().upper()
    return BurpItem(
        url=url, host=host, port=port, protocol=protocol, method=method,
        path=path or (urlsplit(url).path if url else ""),
        status=_int(_text(elem, "status")), request=request,
        response=_decode_payload(elem.find("response")),
        mimetype=_text(elem, "mimetype"), comment=_text(elem, "comment"),
        time=_text(elem, "time"))


def _parse_issue(elem) -> BurpIssue:
    request = response = ""
    rr = elem.find("requestresponse")
    if rr is not None:
        request = _decode_payload(rr.find("request"))
        response = _decode_payload(rr.find("response"))
    return BurpIssue(
        name=_text(elem, "name"), host=_text(elem, "host"),
        path=_text(elem, "path"), location=_text(elem, "location"),
        severity=_text(elem, "severity") or "Information",
        confidence=_text(elem, "confidence") or "Tentative",
        detail=_strip_html(_text(elem, "issueDetail")),
        background=_strip_html(_text(elem, "issueBackground")),
        remediation=_strip_html(_text(elem, "remediationBackground")
                                or _text(elem, "remediationDetail")),
        request=request, response=response,
        serial_number=_text(elem, "serialNumber"),
        type_id=_text(elem, "type"))


def _strip_html(text: str) -> str:
    return re.sub(r"<[^>]+>", "", text or "").strip()


def parse_burp_xml(source) -> dict:
    """自动识别 Burp XML 类型，返回 {"items": [...], "issues": [...]}。"""
    root = _parse_xml(source)
    items, issues = [], []
    if root.tag == "items":
        items = [_parse_item(e) for e in root.findall("item")]
    elif root.tag == "issues":
        issues = [_parse_issue(e) for e in root.findall("issue")]
    else:  # 容错：根节点未知时全树找
        items = [_parse_item(e) for e in root.iter("item")]
        issues = [_parse_issue(e) for e in root.iter("issue")]
    return {"items": items, "issues": issues}


def import_burp_traffic(source) -> list:
    """导入 Burp Proxy/Site map 流量，返回 BurpItem 列表。"""
    return parse_burp_xml(source)["items"]


def import_burp_issues(source) -> list:
    """导入 Burp Scanner 问题，返回 BurpIssue 列表。"""
    return parse_burp_xml(source)["issues"]


def burp_seed_urls(items, same_host: str = "") -> list:
    """流量 → 去重种子 URL（保序）；same_host 给定时只留该主机。"""
    seen, urls = set(), []
    for item in items or []:
        url = item.url if isinstance(item, BurpItem) else str(
            (item or {}).get("url", ""))
        if not url or url in seen:
            continue
        if same_host and urlsplit(url).hostname != same_host:
            continue
        seen.add(url)
        urls.append(url)
    return urls


def import_issues_into_result(result, source) -> int:
    """把 Burp 问题并入 ScanResult，返回实际新增条数。"""
    added = 0
    for issue in import_burp_issues(source):
        if result.add(**issue.to_finding_kwargs()):
            added += 1
    return added


# ---------------------------------------------------------------- 导出
def _finding_dict(f) -> dict:
    if isinstance(f, dict):
        http = f.get("http") or {}
        return {"category": f.get("category", ""),
                "severity": str(f.get("severity", "INFO")).upper(),
                "confidence": f.get("confidence", "确认"),
                "detail": f.get("detail", ""), "evidence": f.get("evidence", ""),
                "url": f.get("url", ""),
                "http_request": f.get("http_request") or http.get("request", ""),
                "http_response": f.get("http_response") or http.get("response", "")}
    return {"category": getattr(f, "category", ""),
            "severity": str(getattr(f, "severity", "INFO")).upper(),
            "confidence": getattr(f, "confidence", "确认"),
            "detail": getattr(f, "detail", ""),
            "evidence": getattr(f, "evidence", ""),
            "url": getattr(f, "url", ""),
            "http_request": getattr(f, "http_request", "") or "",
            "http_response": getattr(f, "http_response", "") or ""}


def _sub(parent, tag, text):
    elem = ET.SubElement(parent, tag)
    elem.text = "" if text is None else str(text)
    return elem


def export_findings_to_burp_xml(result_or_findings, path: str = None) -> str:
    """发现 → Burp <issues> XML 字符串；给 path 时同时落盘。"""
    if isinstance(result_or_findings, dict):
        findings = result_or_findings.get("findings", []) or []
        target = result_or_findings.get("target", "")
    elif isinstance(result_or_findings, (list, tuple)):
        findings, target = list(result_or_findings), ""
    else:
        findings = getattr(result_or_findings, "findings", []) or []
        target = getattr(result_or_findings, "target", "")

    try:
        from core import remediation as _rem
    except Exception:                                    # noqa: BLE001
        _rem = None

    root = ET.Element("issues", {"burpVersion": "Webscanner-export",
                                 "exportTime": ""})
    for i, raw in enumerate(findings, 1):
        f = _finding_dict(raw)
        url = f["url"] or target
        parts = urlsplit(url) if url else None
        host = ""
        if parts and parts.hostname:
            host = f"{parts.scheme or 'http'}://{parts.netloc}"
        issue = ET.SubElement(root, "issue")
        _sub(issue, "serialNumber", i)
        _sub(issue, "type", "0")
        _sub(issue, "name", f["category"] or "Finding")
        host_elem = _sub(issue, "host", host)
        if parts and parts.hostname:
            host_elem.set("ip", parts.hostname)
        _sub(issue, "path", (parts.path if parts else "") or "/")
        _sub(issue, "location", url)
        _sub(issue, "severity", _SEV_TO_BURP.get(f["severity"], "Information"))
        _sub(issue, "confidence", _CONF_TO_BURP.get(f["confidence"], "Tentative"))
        _sub(issue, "issueBackground", f["evidence"])
        _sub(issue, "remediationBackground",
             _rem.get(f["category"]) if _rem else "")
        _sub(issue, "issueDetail", f["detail"])
        if f["http_request"] or f["http_response"]:
            rr = ET.SubElement(issue, "requestresponse")
            req = _sub(rr, "request", base64.b64encode(
                f["http_request"].encode("utf-8", "replace")).decode())
            req.set("base64", "true")
            resp = _sub(rr, "response", base64.b64encode(
                f["http_response"].encode("utf-8", "replace")).decode())
            resp.set("base64", "true")
    ET.indent(root, space="  ")
    xml_text = ET.tostring(root, encoding="unicode", xml_declaration=True)
    if path:
        parent = os.path.dirname(os.path.abspath(str(path)))
        os.makedirs(parent, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(xml_text)
    return xml_text


# 便捷别名
export_to_burp = export_findings_to_burp_xml

__all__ = ["BurpItem", "BurpIssue", "parse_burp_xml", "import_burp_traffic",
           "import_burp_issues", "burp_seed_urls", "import_issues_into_result",
           "export_findings_to_burp_xml", "export_to_burp"]
