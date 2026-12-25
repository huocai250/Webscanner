"""交付打包：报告 + 证据 + 原始数据 一键打成 zip。

包内结构::

    MANIFEST.json          清单（目标/时间/计数/每文件 sha256+大小）
    README.txt             包说明（如何打开、文件清单）
    report/report.html|md|json|csv|pdf   报告（按 formats 生成）
    evidence/001_<类别>.txt              每条发现的证据 + HTTP 报文
    raw/findings.json                    原始发现数据（全字段）
    raw/summary.json                     汇总（评分/分布/攻击链）
    raw/http/001_request.http            原始请求（有报文才有）
    raw/http/001_response.http           原始响应
    extra/<文件名>                       调用方附加文件（可选）

安全约定：
- ``extra_files`` 只收普通文件，包内名只取 basename，杜绝路径穿越；
- ``redact=True`` 时证据与原始报文走 core.evidence.redact 脱敏，
  报告走既有 --redact 语义的 SARIF 脱敏路径之外，HTML/MD/JSON
  由本模块对证据字段统一脱敏后再生成（见 _redacted_copy）。
- 不联网、不执行包内任何东西；verify 只读校验哈希。
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import tempfile
import zipfile
from datetime import datetime

from utils.report_i18n import normalize_lang, render_html, render_markdown

_FORMAT_EXT = {"html": "html", "md": "md", "markdown": "md", "json": "json",
               "csv": "csv", "sarif": "sarif", "pdf": "pdf", "txt": "txt"}
_SAFE = re.compile(r"[^0-9A-Za-z\u4e00-\u9fff._-]+")


def _safe_name(name: str, fallback: str = "file") -> str:
    base = os.path.basename(str(name or "")).strip()
    base = _SAFE.sub("_", base).strip("._") or fallback
    return base[:80]


def _findings(result):
    if isinstance(result, dict):
        return list(result.get("findings", []) or [])
    return list(getattr(result, "findings", []) or [])


def _finding_dict(f) -> dict:
    if isinstance(f, dict):
        http = f.get("http") or {}
        return {
            "category": f.get("category", ""),
            "severity": str(f.get("severity", "INFO")).upper(),
            "confidence": f.get("confidence", "确认"),
            "detail": f.get("detail", ""), "evidence": f.get("evidence", ""),
            "url": f.get("url", ""), "time": f.get("time", ""),
            "http_request": f.get("http_request") or http.get("request", ""),
            "http_response": f.get("http_response") or http.get("response", ""),
        }
    if hasattr(f, "to_dict"):
        d = f.to_dict()
        http = d.get("http") or {}
        d["http_request"] = http.get("request", "")
        d["http_response"] = http.get("response", "")
        return d
    return {"category": getattr(f, "category", ""),
            "severity": getattr(f, "severity", "INFO"),
            "confidence": getattr(f, "confidence", "确认"),
            "detail": getattr(f, "detail", ""),
            "evidence": getattr(f, "evidence", ""),
            "url": getattr(f, "url", ""), "time": getattr(f, "time", ""),
            "http_request": getattr(f, "http_request", "") or "",
            "http_response": getattr(f, "http_response", "") or ""}


def _summary(result, findings) -> dict:
    if isinstance(result, dict):
        meta = result.get("meta") or {}
        return {"target": result.get("target") or meta.get("target", ""),
                "risk_score": result.get("risk_score", meta.get("risk_score")),
                "risk_grade": result.get("risk_grade", meta.get("risk_grade")),
                "chains": result.get("chains", []) or []}
    return {
        "target": getattr(result, "target", ""),
        "risk_score": result.risk_score() if hasattr(result, "risk_score") else None,
        "risk_grade": result.risk_grade() if hasattr(result, "risk_grade") else None,
        "summary": result.summary() if hasattr(result, "summary") else {},
        "requests": getattr(result, "request_count", 0),
        "chains": getattr(result, "chains", []) or [],
    }


def _redact(text) -> str:
    from core.evidence import redact
    return redact(str(text or ""))


def _maybe_redact(text, redact: bool) -> str:
    return _redact(text) if redact else str(text or "")


def _report_bytes(result, fmt: str, lang: str, redact: bool,
                  tmpdir: str) -> bytes:
    """生成单份报告字节。zh 走既有 utils.report（行为不变），
    en 的 html/md 走多语言模板；redact 时证据先脱敏再渲染。"""
    if fmt in ("html", "md") and (lang == "en" or redact):
        view = _dict_view(result, redact)
        text = render_html(view, lang=lang) if fmt == "html" else \
            render_markdown(view, lang=lang)
        return text.encode("utf-8")
    if fmt == "txt":
        from utils.report_i18n import render_text
        return render_text(_dict_view(result, redact), lang=lang).encode("utf-8")
    # 既有报告函数写文件：落临时文件再读回（dict 输入先转 ScanResult 视图）
    from utils import report as _report
    saver = {"html": _report.save_html, "md": _report.save_markdown,
             "json": _report.save_json, "csv": _report.save_csv,
             "pdf": _report.save_pdf}.get(fmt)
    if fmt == "sarif":
        path = os.path.join(tmpdir, "report.sarif")
        _report.save_sarif(_scan_result_view(result), path, redact=redact)
    elif saver is not None:
        path = os.path.join(tmpdir, f"report.{_FORMAT_EXT[fmt]}")
        saver(_scan_result_view(result), path)
    else:
        raise ValueError(f"不支持的报告格式: {fmt}")
    with open(path, "rb") as fh:
        return fh.read()


def _dict_view(result, redact: bool) -> dict:
    findings = []
    for f in _findings(result):
        d = _finding_dict(f)
        if redact:
            for k in ("evidence", "http_request", "http_response"):
                d[k] = _redact(d.get(k, ""))
        findings.append(d)
    s = _summary(result, findings)
    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for d in findings:
        if d["severity"] in counts:
            counts[d["severity"]] += 1
    start = getattr(result, "start_time", None)
    return {"target": s["target"], "findings": findings, "chains": s["chains"],
            "risk_score": s["risk_score"] or 0,
            "risk_grade": s["risk_grade"] or "良好",
            "scan_time": start.strftime("%Y-%m-%d %H:%M:%S")
            if hasattr(start, "strftime") else "",
            "elapsed": result.elapsed() if hasattr(result, "elapsed") else "",
            "requests": s.get("requests", 0)}


def _scan_result_view(result):
    """dict 输入转成 ScanResult 供既有报告函数使用；ScanResult 原样返回。"""
    if not isinstance(result, dict):
        return result
    from core.result import ScanResult
    view = _dict_view(result, redact=False)
    sr = ScanResult(view["target"] or "target")
    for d in view["findings"]:
        sr.add(d["category"] or "信息收集", d["severity"], d["detail"],
               evidence=d["evidence"], url=d["url"],
               confidence=d["confidence"],
               http_request=d["http_request"],
               http_response=d["http_response"])
    for ch in view["chains"]:
        sr.add_chain(ch.get("name", ""), ch.get("severity", "INFO"),
                     ch.get("steps", []), ch.get("evidence", ""))
    sr.request_count = view["requests"] or 0
    return sr


def build_delivery_package(result, output_zip: str, lang=None,
                           formats=("html", "md", "json", "csv"),
                           include_evidence: bool = True,
                           include_raw: bool = True,
                           extra_files=None, redact: bool = False) -> dict:
    """把一次扫描结果打成交付 zip，返回包信息 dict。

    返回 ``{"path", "entries", "findings", "target", "sha256"}``
    （sha256 为 zip 文件本身的哈希，便于交付时核对）。
    """
    lang = normalize_lang(lang)
    findings = [_finding_dict(f) for f in _findings(result)]
    summary = _summary(result, findings)
    entries: dict[str, bytes] = {}

    fmts = []
    for fmt in formats or ():
        f = str(fmt).lower().lstrip(".")
        if f not in _FORMAT_EXT:
            raise ValueError(f"不支持的报告格式: {fmt}")
        if f not in fmts:
            fmts.append(f)
    with tempfile.TemporaryDirectory(prefix="webscanner-delivery-") as tmp:
        for fmt in fmts:
            entries[f"report/report.{_FORMAT_EXT[fmt]}"] = _report_bytes(
                result, fmt, lang, redact, tmp)

    if include_evidence:
        for i, d in enumerate(findings, 1):
            lines = [
                f"[{d['severity']}] [{d['category']}] {d['detail']}",
                f"置信度: {d['confidence']}",
                f"URL: {d['url'] or '-'}",
                f"时间: {d['time'] or '-'}",
                "",
                "证据:",
                _maybe_redact(d["evidence"], redact) or "（无）",
            ]
            if d["http_request"]:
                lines += ["", "--- HTTP 请求 ---",
                          _maybe_redact(d["http_request"], redact)]
            if d["http_response"]:
                lines += ["", "--- HTTP 响应 ---",
                          _maybe_redact(d["http_response"], redact)]
            name = f"evidence/{i:03d}_{_safe_name(d['category'], 'finding')}.txt"
            entries[name] = ("\n".join(lines) + "\n").encode("utf-8")

    if include_raw:
        raw_findings = copy.deepcopy(findings)
        if redact:
            for d in raw_findings:
                for k in ("evidence", "http_request", "http_response"):
                    d[k] = _redact(d.get(k, ""))
        entries["raw/findings.json"] = json.dumps(
            raw_findings, ensure_ascii=False, indent=2).encode("utf-8")
        entries["raw/summary.json"] = json.dumps(
            summary, ensure_ascii=False, indent=2,
            default=str).encode("utf-8")
        for i, d in enumerate(findings, 1):
            if d["http_request"]:
                entries[f"raw/http/{i:03d}_request.http"] = _maybe_redact(
                    d["http_request"], redact).encode("utf-8")
            if d["http_response"]:
                entries[f"raw/http/{i:03d}_response.http"] = _maybe_redact(
                    d["http_response"], redact).encode("utf-8")

    for extra in extra_files or ():
        path = str(extra)
        if not os.path.isfile(path):
            raise FileNotFoundError(f"附加文件不存在或不是普通文件: {path}")
        arc = f"extra/{_safe_name(path)}"
        if arc in entries:                      # 同名附加文件加序号防覆盖
            stem, dot, ext = arc.rpartition(".")
            n = 2
            while f"{stem}_{n}{dot}{ext}" in entries:
                n += 1
            arc = f"{stem}_{n}{dot}{ext}"
        with open(path, "rb") as fh:
            entries[arc] = fh.read()

    manifest = {
        "tool": "Webscanner",
        "target": summary["target"],
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "lang": lang,
        "redacted": bool(redact),
        "findings": len(findings),
        "risk_score": summary["risk_score"],
        "risk_grade": summary["risk_grade"],
        "files": [
            {"path": name, "size": len(data),
             "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in sorted(entries.items())
        ],
    }
    entries["MANIFEST.json"] = json.dumps(
        manifest, ensure_ascii=False, indent=2).encode("utf-8")
    entries["README.txt"] = (
        "Webscanner 交付包\n"
        f"目标: {summary['target']}\n"
        f"生成时间: {manifest['generated_at']}\n"
        f"发现总数: {len(findings)}"
        f"（风险评分 {summary['risk_score']}/100 {summary['risk_grade']}）\n\n"
        "目录说明:\n"
        "  report/    扫描报告（浏览器打开 report.html 即可）\n"
        "  evidence/  每条发现的证据与 HTTP 报文（可贴入 Burp Repeater 复现）\n"
        "  raw/       原始数据 JSON 与原始 HTTP 报文\n"
        "  extra/     附加文件（如有）\n"
        "  MANIFEST.json  文件清单与 sha256，可用 delivery.verify 校验完整性\n"
    ).encode("utf-8")

    out = str(output_zip)
    parent = os.path.dirname(os.path.abspath(out))
    os.makedirs(parent, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(entries):
            zf.writestr(name, entries[name])
    with open(out, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    return {"path": out, "entries": sorted(entries),
            "findings": len(findings), "target": summary["target"],
            "sha256": digest, "manifest": manifest}


# 便捷别名
package_delivery = build_delivery_package


def verify_delivery_package(path: str) -> dict:
    """校验交付包：zip 可读 + MANIFEST 中每文件存在且 sha256 匹配。"""
    result = {"path": str(path), "valid": False, "entries": [],
              "missing": [], "mismatched": [], "manifest": None, "error": ""}
    try:
        with zipfile.ZipFile(str(path)) as zf:
            bad = zf.testzip()
            if bad:
                result["error"] = f"损坏条目: {bad}"
                return result
            result["entries"] = sorted(zf.namelist())
            if "MANIFEST.json" not in zf.namelist():
                result["error"] = "缺少 MANIFEST.json"
                return result
            manifest = json.loads(zf.read("MANIFEST.json").decode("utf-8"))
            result["manifest"] = manifest
            for item in manifest.get("files", []):
                name = item.get("path", "")
                if name not in zf.namelist():
                    result["missing"].append(name)
                    continue
                data = zf.read(name)
                if hashlib.sha256(data).hexdigest() != item.get("sha256"):
                    result["mismatched"].append(name)
    except (OSError, zipfile.BadZipFile, ValueError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
    result["valid"] = not result["missing"] and not result["mismatched"]
    return result


__all__ = ["build_delivery_package", "package_delivery",
           "verify_delivery_package"]
