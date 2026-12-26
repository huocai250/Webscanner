"""
扫描对比报告（diff）：两次扫描结果 -> 新增 / 已修复 / 持续存在。

输入形态（与现有代码对齐）：
  - utils/report.py:save_json 写出的 JSON 报告 dict：
        {"meta": {target, scan_time, risk_score, ...},
         "summary": {...}, "findings": [{category, severity, confidence,
         detail, evidence, url, time, http, owasp, remediation}, ...]}
    注：现有 Finding（core/result.py）没有 module 字段；若 finding 里
    带了 module / scanner / source_module（外部或未来版本），指纹会用它，
    没有则该段为空、靠 category 区分，不臆造来源。
  - findings 列表（dict 列表，如 core/db.py:ResultDB.findings() 的返回值，
    或 aggregated() 的聚合条目——带 urls 列表时逐 URL 展开）；
  - ScanResult 对象（或任何带 .findings / .target 的对象，
    findings 元素可以是 Finding 对象或 dict）；
  - JSON 报告文件路径（load_report / diff_files）。

稳定指纹 = sha256(module + category(规范化) + url(归一化) + detail(归一化))。
severity / confidence / evidence / time 不进指纹：等级变了仍算「持续存在」，
并在条目里标 severity_changed，而不是误报成一删一增。

detail / url 归一化只抹易变部分，防两次扫描的随机差异造成误判：
  - 时间：ISO 日期时间、日期、时刻、10/13 位 Unix 时间戳、耗时（123ms / 1.2s）；
  - 随机标识：UUID、长十六进制串、长随机 token、wvs_ 探针标记、
    token/nonce/session/canary 等键值对的值、URL 里易变查询参数的值；
  - URL：scheme/host 小写、默认端口、fragment、末尾斜杠、查询参数排序。
  端口、状态码、版本号、CVE 编号等有语义的数字保留，不做一刀切抹除。

用法：
    from core.diff_report import diff, diff_files, render_markdown, to_json
    d = diff_files("old.json", "new.json")     # 结构化 dict
    md = render_markdown(d)                    # Markdown 文本
    js = to_json(d)                            # JSON 文本
    python -m core.diff_report old.json new.json [--format md|json]
                               [--out FILE] [--fail-on-added]

无 AI 对接，纯本地对比。
Author: 火柴 | GitHub: huocai250
"""
import hashlib
import json
import os
import re
from collections import Counter
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse

try:  # 分类规范化与全项目共用一份（core/categories.py 是唯一事实来源）
    from core.categories import normalize as _normalize_category
except Exception:  # pragma: no cover - 独立导入时兜底
    def _normalize_category(category):
        return str(category or "").strip()

__all__ = [
    "normalize_detail", "normalize_url", "finding_fingerprint", "fingerprint",
    "extract_findings", "load_report", "diff", "diff_scans", "diff_files",
    "render_markdown", "to_json", "write_diff", "main",
]

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# URL 查询参数里值易变、只保留参数名的键（小写比较）
_VOLATILE_PARAMS = {
    "token", "access_token", "auth", "session", "sessionid", "sid",
    "nonce", "csrf", "csrf_token", "_csrf", "ts", "timestamp", "time",
    "_", "rand", "random", "cache", "cachebuster", "cb", "v_ts",
    "sign", "signature", "key", "api_key", "apikey",
}

# detail 归一化规则：(正则, 替换)。顺序有讲究——先长后短、先具体后宽泛。
_DETAIL_RULES = [
    # ISO 日期时间 / 日期 / 时刻
    (re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?"
                r"([+-]\d{2}:?\d{2}|Z)?"), "<time>"),
    (re.compile(r"\d{4}[-/]\d{1,2}[-/]\d{1,2}"), "<date>"),
    (re.compile(r"\b\d{1,2}:\d{2}(:\d{2})?\b"), "<time>"),
    # Unix 时间戳（秒 10 位 / 毫秒 13 位，以 1 开头避免误伤普通长数字）
    (re.compile(r"\b1\d{9}(\d{3})?\b"), "<ts>"),
    # 耗时：123ms / 1.23s / 耗时 456 毫秒（裸数字+单位才算，状态码不受影响）
    (re.compile(r"\b\d+(\.\d+)?\s*(ms|毫秒)\b", re.I), "<elapsed>"),
    (re.compile(r"(耗时|elapsed|took|duration|响应时间|延迟)\s*[:：]?\s*"
                r"\d+(\.\d+)?\s*(s|秒|ms|毫秒)?", re.I), r"\1 <elapsed>"),
    # UUID / 长十六进制（哈希、随机 hex；CVE、版本号长度不够不会误伤）
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<uuid>"),
    (re.compile(r"\b0x[0-9a-fA-F]{6,}\b"), "<hex>"),
    (re.compile(r"\b[0-9a-fA-F]{16,}\b"), "<hex>"),
    # 本工具的探针/回显标记（wvs_xxxx、canary 随机串）
    (re.compile(r"\bwvs[_-][A-Za-z0-9_-]+\b"), "<probe>"),
    # 键值对里的易变值：token=xxx / nonce: xxx / session='xxx' 等
    (re.compile(r"((?:access[_-]?token|token|nonce|session(?:id)?|sid|csrf"
                r"(?:[_-]?token)?|canary|marker|random|rand|sign(?:ature)?"
                r"|api[_-]?key)\s*[:=]\s*)[\"']?[^\s\"',;)\]]+",
                re.I), r"\1<volatile>"),
    # 长随机串：>=20 位且字母数字混合（纯字母单词、纯数字不算）
    (re.compile(r"\b(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])"
                r"[A-Za-z0-9_-]{20,}\b"), "<token>"),
]


def normalize_detail(detail) -> str:
    """detail 归一化：抹时间/随机数等易变部分，保留语义文本。"""
    text = str(detail or "")
    # detail 里嵌的 URL 先按 URL 规则归一化（查询参数里的 token 等）
    text = re.sub(r"https?://[^\s\"'<>)\]]+",
                  lambda m: normalize_url(m.group(0)), text)
    for pattern, repl in _DETAIL_RULES:
        text = pattern.sub(repl, text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def normalize_url(url) -> str:
    """URL 归一化：大小写/默认端口/fragment/末尾斜杠/参数排序/易变参数值。"""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        p = urlparse(raw)
    except ValueError:
        return raw
    if not p.scheme and not p.netloc:      # 相对路径：只做轻量清理
        path = unquote(p.path)
        if len(path) > 1:
            path = path.rstrip("/")
        return path
    scheme = p.scheme.lower()
    host = (p.hostname or "").lower()
    port = p.port
    if (scheme, port) in (("http", 80), ("https", 443)):
        port = None
    netloc = host + (f":{port}" if port else "")
    path = unquote(p.path or "/")
    if len(path) > 1:
        path = path.rstrip("/")
    pairs = []
    for k, v in parse_qsl(p.query, keep_blank_values=True):
        if k.lower() in _VOLATILE_PARAMS:
            v = "<volatile>"
        pairs.append((k, v))
    pairs.sort()
    return urlunparse((scheme, netloc, path, "", urlencode(pairs), ""))


def _finding_module(f: dict) -> str:
    for key in ("module", "scanner", "source_module", "plugin"):
        if f.get(key):
            return str(f[key]).strip()
    return ""


def fingerprint_parts(f: dict) -> tuple:
    """指纹的四元组（module, category, url, detail），均已归一化。"""
    return (
        _finding_module(f),
        _normalize_category(f.get("category") or ""),
        normalize_url(f.get("url") or ""),
        normalize_detail(f.get("detail") or ""),
    )


def finding_fingerprint(f: dict) -> str:
    """稳定指纹：四元组 sha256 前 16 位十六进制。"""
    joined = "\x1f".join(fingerprint_parts(f))
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


fingerprint = finding_fingerprint


# ---------------------------------------------------------------- 输入归一
def _as_dict(item) -> dict:
    if isinstance(item, dict):
        return dict(item)
    if hasattr(item, "to_dict"):
        return dict(item.to_dict())
    # Finding 对象等：按属性取
    return {k: getattr(item, k, "") for k in
            ("category", "severity", "confidence", "detail", "evidence",
             "url", "time", "module") if hasattr(item, k)}


def extract_findings(data) -> list:
    """从报告 dict / findings 列表 / ScanResult 里抽出 finding dict 列表。

    aggregated() 形态（urls 列表、无 url）逐 URL 展开；无 URL 时保留一条。
    """
    if data is None:
        return []
    if isinstance(data, (list, tuple)):
        items = list(data)
    elif isinstance(data, dict):
        items = data.get("findings")
        if items is None:
            items = data.get("aggregated") or []
    elif hasattr(data, "findings"):
        items = list(data.findings)
    else:
        raise TypeError(f"无法识别的扫描结果类型: {type(data).__name__}")
    out = []
    for item in items or []:
        f = _as_dict(item)
        urls = f.pop("urls", None)
        if urls and not f.get("url"):
            for u in urls:
                out.append({**f, "url": u})
        else:
            out.append(f)
    return out


def _meta_of(data) -> dict:
    if isinstance(data, dict):
        meta = data.get("meta") or {}
        return {"target": meta.get("target", ""),
                "scan_time": meta.get("scan_time", ""),
                "risk_score": meta.get("risk_score"),
                "risk_grade": meta.get("risk_grade", "")}
    if hasattr(data, "findings"):          # ScanResult
        start = getattr(data, "start_time", None)
        return {"target": getattr(data, "target", ""),
                "scan_time": start.isoformat() if hasattr(start, "isoformat")
                else str(start or ""),
                "risk_score": data.risk_score()
                if hasattr(data, "risk_score") else None,
                "risk_grade": data.risk_grade()
                if hasattr(data, "risk_grade") else ""}
    return {"target": "", "scan_time": "", "risk_score": None, "risk_grade": ""}


def load_report(source):
    """读一份扫描结果：JSON 文件路径 / 已解析的 dict / list / ScanResult，
    统一返回 {"meta": {...}, "findings": [dict, ...]}。"""
    if isinstance(source, (str, os.PathLike)):
        with open(source, encoding="utf-8") as fh:
            data = json.load(fh)
    else:
        data = source
    return {"meta": _meta_of(data), "findings": extract_findings(data)}


# ---------------------------------------------------------------- 对比
def _index(findings: list) -> dict:
    """指纹 -> finding。同指纹多条时保留等级最高的一条（其余视为重复）。"""
    out = {}
    for f in findings:
        fp = finding_fingerprint(f)
        prev = out.get(fp)
        if prev is None or (_SEVERITY_ORDER.get(str(f.get("severity", "")).upper(), 9)
                            < _SEVERITY_ORDER.get(
                                str(prev.get("severity", "")).upper(), 9)):
            out[fp] = f
    return out


def _entry(fp: str, f: dict, **extra) -> dict:
    e = {
        "fingerprint": fp,
        "module": _finding_module(f),
        "category": _normalize_category(f.get("category") or ""),
        "severity": str(f.get("severity") or "").upper(),
        "confidence": f.get("confidence", ""),
        "detail": f.get("detail", ""),
        "url": f.get("url", ""),
        "evidence": f.get("evidence", ""),
        "time": f.get("time", ""),
    }
    e.update(extra)
    return e


def _sort_key(e: dict):
    return (_SEVERITY_ORDER.get(e["severity"], 9), e["category"],
            e["url"], e["detail"])


def _by_severity(entries: list) -> dict:
    counts = Counter(e["severity"] or "INFO" for e in entries)
    return {s: counts.get(s, 0) for s in
            ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}


def diff(old, new) -> dict:
    """对比两次扫描（入参形态见模块 docstring），返回结构化 dict：

    {"meta": {old: {...}, new: {...}},
     "summary": {old_total, new_total, added, fixed, persistent, net,
                 by_severity: {added/fixed/persistent: {等级: 数}}},
     "added": [...], "fixed": [...], "persistent": [...]}
    persistent 条目带 previous_severity / severity_changed。
    """
    old_rep, new_rep = load_report(old), load_report(new)
    old_idx = _index(old_rep["findings"])
    new_idx = _index(new_rep["findings"])

    added = [_entry(fp, new_idx[fp]) for fp in new_idx if fp not in old_idx]
    fixed = [_entry(fp, old_idx[fp]) for fp in old_idx if fp not in new_idx]
    persistent = []
    for fp in new_idx:
        if fp not in old_idx:
            continue
        prev_sev = str(old_idx[fp].get("severity") or "").upper()
        cur_sev = str(new_idx[fp].get("severity") or "").upper()
        persistent.append(_entry(
            fp, new_idx[fp],
            previous_severity=prev_sev,
            severity_changed=prev_sev != cur_sev,
            first_seen=old_idx[fp].get("time", ""),
        ))
    for lst in (added, fixed, persistent):
        lst.sort(key=_sort_key)

    return {
        "meta": {"old": old_rep["meta"], "new": new_rep["meta"]},
        "summary": {
            "old_total": len(old_idx),
            "new_total": len(new_idx),
            "added": len(added),
            "fixed": len(fixed),
            "persistent": len(persistent),
            "net": len(added) - len(fixed),
            "by_severity": {
                "added": _by_severity(added),
                "fixed": _by_severity(fixed),
                "persistent": _by_severity(persistent),
            },
        },
        "added": added,
        "fixed": fixed,
        "persistent": persistent,
    }


diff_scans = diff


def diff_files(old_path, new_path) -> dict:
    """读两份 JSON 报告文件做对比（CLI / 脚本入口）。"""
    return diff(load_report(old_path), load_report(new_path))


# ---------------------------------------------------------------- 输出
def _md_cell(text) -> str:
    return str(text or "").replace("|", "\\|").replace("\r", " ") \
        .replace("\n", " ").strip()


def _md_section(title: str, entries: list, persistent=False) -> list:
    lines = [f"## {title}（{len(entries)}）", ""]
    if not entries:
        lines += ["无。", ""]
        return lines
    head = "| 等级 | 分类 | URL | 详情 |"
    sep = "|---|---|---|---|"
    if persistent:
        head = "| 等级 | 分类 | URL | 详情 | 变化 |"
        sep = "|---|---|---|---|---|"
    lines += [head, sep]
    for e in entries:
        row = (f"| {e['severity']} | {_md_cell(e['category'])} "
               f"| {_md_cell(e['url'])} | {_md_cell(e['detail'])} |")
        if persistent:
            change = (f"{e['previous_severity']} → {e['severity']}"
                      if e.get("severity_changed") else "—")
            row += f" {change} |"
        lines.append(row)
    lines.append("")
    return lines


def render_markdown(d: dict, title: str = "扫描对比报告") -> str:
    """把 diff() 的结构化结果渲染成 Markdown 文本。"""
    s, meta = d["summary"], d.get("meta", {})
    old_m, new_m = meta.get("old", {}), meta.get("new", {})
    lines = [f"# {title}", ""]
    if old_m.get("target") or new_m.get("target"):
        lines.append(f"- 目标：{new_m.get('target') or old_m.get('target')}")
    if old_m.get("scan_time") or new_m.get("scan_time"):
        lines.append(f"- 对比：{old_m.get('scan_time') or '?'} → "
                     f"{new_m.get('scan_time') or '?'}")
    if old_m.get("risk_score") is not None or new_m.get("risk_score") is not None:
        lines.append(f"- 风险评分：{old_m.get('risk_score')} → "
                     f"{new_m.get('risk_score')}")
    lines += [
        f"- 发现总数：{s['old_total']} → {s['new_total']}"
        f"（净变化 {s['net']:+d}）",
        f"- 新增 {s['added']} · 已修复 {s['fixed']} · "
        f"持续存在 {s['persistent']}",
        "",
        "| | CRITICAL | HIGH | MEDIUM | LOW | INFO |",
        "|---|---|---|---|---|---|",
    ]
    for key, label in (("added", "新增"), ("fixed", "已修复"),
                       ("persistent", "持续存在")):
        c = s["by_severity"][key]
        lines.append(f"| {label} | {c['CRITICAL']} | {c['HIGH']} | "
                     f"{c['MEDIUM']} | {c['LOW']} | {c['INFO']} |")
    lines.append("")
    lines += _md_section("新增", d["added"])
    lines += _md_section("已修复", d["fixed"])
    lines += _md_section("持续存在", d["persistent"], persistent=True)
    return "\n".join(lines).rstrip() + "\n"


def to_json(d: dict, indent: int = 2) -> str:
    """diff 结果 -> JSON 文本。"""
    return json.dumps(d, ensure_ascii=False, indent=indent)


def write_diff(d: dict, md_path: str = None, json_path: str = None) -> dict:
    """把 diff 结果落盘（Markdown / JSON 任一或两者），返回写出的路径。"""
    written = {}
    if md_path:
        with open(md_path, "w", encoding="utf-8") as f:
            f.write(render_markdown(d))
        written["markdown"] = md_path
    if json_path:
        with open(json_path, "w", encoding="utf-8") as f:
            f.write(to_json(d))
        written["json"] = json_path
    return written


# ---------------------------------------------------------------- CLI
def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(
        prog="diff_report", description="两次扫描 JSON 报告对比")
    ap.add_argument("old", help="旧扫描 JSON 报告")
    ap.add_argument("new", help="新扫描 JSON 报告")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--out", default="", help="输出文件（默认打印到 stdout）")
    ap.add_argument("--fail-on-added", action="store_true",
                    help="有新增发现时退出码为 1（CI 门禁）")
    args = ap.parse_args(argv)
    try:
        d = diff_files(args.old, args.new)
    except (OSError, ValueError) as e:
        print(f"错误: 读取报告失败: {e}")
        return 2
    text = render_markdown(d) if args.format == "md" else to_json(d)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
        s = d["summary"]
        print(f"已写入 {args.out}：新增 {s['added']} / 已修复 {s['fixed']} "
              f"/ 持续存在 {s['persistent']}")
    else:
        print(text, end="" if text.endswith("\n") else "\n")
    if args.fail_on_added and d["summary"]["added"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
