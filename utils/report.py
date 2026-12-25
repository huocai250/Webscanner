"""
报告生成模块（终端 / JSON / HTML / Markdown / CSV / SARIF / PDF）
Author: 火柴 | GitHub: huocai250

v4.0 改进：
  - HTML 报告全字段转义（修复报告自身可被注入的问题）
  - 增加风险评分/等级、按严重程度分组、每类修复建议、置信度
  - 新增 Markdown 与 CSV 导出

P1 改进：
  - PDF 导出（utils.pdf_writer 零依赖手写，中文 STSong-Light）
  - 报告模板定制：save_html/save_pdf 接受 template dict
    （title 标题 / org 机构名 / logo_text 页眉标识 / footer 页脚 /
     accent 强调色 #rrggbb），缺省与旧版输出一致
"""
import csv
import json
import re
import html
from core.colors import Colors, raw
from core.result import ScanResult
from core.version import __tool_version__
from core import remediation
from core.categories import owasp_of
from core.evidence import preview as http_preview
from core.evidence import redact as _evidence_redact

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_COLOR = {
    "CRITICAL": "#ff4444", "HIGH": "#ff7700",
    "MEDIUM": "#ffcc00", "LOW": "#44aaff", "INFO": "#8b949e",
}
GRADE_COLOR = {"严重": "#ff4444", "高危": "#ff7700", "中危": "#ffcc00",
               "低危": "#44aaff", "良好": "#3fb950"}


def _template(template) -> dict:
    """归一化报告模板定制参数（全部可选，缺省保持旧版外观）。"""
    t = dict(template or {})
    accent = str(t.get("accent") or "#58a6ff")
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", accent):
        accent = "#58a6ff"
    return {
        "title": str(t.get("title") or ""),
        "org": str(t.get("org") or ""),
        "logo_text": str(t.get("logo_text") or ""),
        "footer": str(t.get("footer") or ""),
        "accent": accent,
    }


def _hex_rgb(hex_color: str):
    h = hex_color.lstrip("#")
    return tuple(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))


# ---------------------------------------------------------------- 终端
def print_terminal(result: ScanResult):
    counts = result.summary()
    total = sum(counts.values())
    score = result.risk_score()
    grade = result.risk_grade()

    raw(f"\n{Colors.BOLD}{'═'*65}{Colors.RESET}")
    raw(f"{Colors.BOLD}  扫描报告  |  {result.target}{Colors.RESET}")
    raw(f"{'═'*65}")
    raw(f"  开始时间 : {result.start_time.strftime('%Y-%m-%d %H:%M:%S')}")
    raw(f"  耗时     : {result.elapsed()}   |   请求数: {result.request_count}")
    raw(f"  风险评分 : {Colors.BOLD}{score}/100  [{grade}]{Colors.RESET}")
    raw(f"  发现总数 : {total}")
    if getattr(result, "suppressed", 0):
        raw(f"  已过滤   : {result.suppressed} 条（低于 --min-severity "
            f"{getattr(result, 'min_severity', 'MEDIUM')} 的发现未计入）")
    raw(f"  风险分布 : "
        f"{Colors.RED}CRITICAL:{counts['CRITICAL']}  HIGH:{counts['HIGH']}{Colors.RESET}  "
        f"{Colors.YELLOW}MEDIUM:{counts['MEDIUM']}{Colors.RESET}  "
        f"{Colors.BLUE}LOW:{counts['LOW']}{Colors.RESET}  "
        f"INFO:{counts['INFO']}")
    raw(f"{'═'*65}\n")

    # v13：攻击链
    chains = getattr(result, "chains", []) or []
    if chains:
        raw(f"{Colors.RED}{Colors.BOLD}▶ 攻击链 ({len(chains)}){Colors.RESET}")
        for ch in chains:
            raw(f"  {Colors.BOLD}[{ch['severity']}] {ch['name']}{Colors.RESET}")
            for step in ch.get("steps", []):
                raw(f"    {Colors.DIM}→{Colors.RESET} {step}")
            if ch.get("evidence"):
                raw(f"    {Colors.DIM}证据: {str(ch['evidence'])[:150]}{Colors.RESET}")
        raw("")

    # v13：战利品
    store = getattr(result, "store", None)
    if store is not None and store.count():
        raw(f"{Colors.MAGENTA}{Colors.BOLD}▶ 战利品{Colors.RESET}")
        for line in store.summary():
            raw(f"  {line}")
        raw("")

    groups = result.aggregated()
    dup_groups = [g for g in groups if g["count"] > 1]
    if dup_groups:
        saved = sum(g["count"] for g in dup_groups) - len(dup_groups)
        raw(f"{Colors.DIM}聚合视图：{len(groups)} 组（合并了 {saved} 条重复命中）{Colors.RESET}")
        for g in dup_groups[:15]:
            more = f" 等 {len(g['urls'])} 个 URL" if len(g["urls"]) > 1 else ""
            raw(f"  {Colors.DIM}[{g['severity']}] {g['category']} ×{g['count']}"
                f"{Colors.RESET} {g['detail'][:60]}{more}")
        raw("")

    for sev in SEV_ORDER:
        items = result.by_severity(sev)
        if not items:
            continue
        color = {
            "CRITICAL": Colors.RED + Colors.BOLD, "HIGH": Colors.RED,
            "MEDIUM": Colors.YELLOW, "LOW": Colors.BLUE, "INFO": Colors.CYAN,
        }[sev]
        raw(f"{color}▶ {sev} ({len(items)}){Colors.RESET}")
        for item in items:
            conf = f" {Colors.DIM}({item.confidence}){Colors.RESET}" if item.confidence != "确认" else ""
            raw(f"  {Colors.DIM}[{item.category}]{Colors.RESET} {item.detail}{conf}")
            if item.url:
                raw(f"    {Colors.DIM}URL     : {item.url}{Colors.RESET}")
            if item.evidence:
                raw(f"    {Colors.DIM}Evidence: {str(item.evidence)[:120]}{Colors.RESET}")
            if getattr(item, "http_request", ""):
                raw(f"    {Colors.DIM}HTTP    : "
                    f"{http_preview(item.http_request, item.http_response)}{Colors.RESET}")
        raw("")


# ---------------------------------------------------------------- JSON
def save_json(result: ScanResult, path: str):
    data = {
        "meta": {
            "tool": __tool_version__,
            "author": "火柴",
            "github": "https://github.com/huocai250",
            "target": result.target,
            "scan_time": result.start_time.isoformat(),
            "elapsed": result.elapsed(),
            "requests": result.request_count,
            "risk_score": result.risk_score(),
            "risk_grade": result.risk_grade(),
        },
        "summary": {
            **result.summary(),
            "score": result.risk_score(),
            "grade": result.risk_grade(),
            "min_severity": getattr(result, "min_severity", "INFO"),
            "suppressed": getattr(result, "suppressed", 0),
        },
        "chains": getattr(result, "chains", []) or [],
        "loot": (getattr(result, "store", None).to_dict()
                 if getattr(result, "store", None) else {}),
        "aggregated": result.aggregated(),
        "findings": [
            {**f.to_dict(), "owasp": owasp_of(f.category),
             "remediation": remediation.get(f.category)}
            for f in result.findings
        ],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    raw(f"{Colors.GREEN}[+] JSON 报告已保存: {path}{Colors.RESET}")


# ---------------------------------------------------------------- CSV
def save_csv(result: ScanResult, path: str):
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["severity", "confidence", "category", "detail", "url",
                    "evidence", "remediation", "time"])
        for fd in result.findings:
            w.writerow([fd.severity, fd.confidence, fd.category, fd.detail,
                        fd.url, str(fd.evidence)[:300],
                        remediation.get(fd.category), fd.time])
    raw(f"{Colors.GREEN}[+] CSV 报告已保存: {path}{Colors.RESET}")


# ---------------------------------------------------------------- Markdown
def save_markdown(result: ScanResult, path: str):
    counts = result.summary()
    lines = [
        f"# {__tool_version__} 扫描报告",
        "",
        f"- **目标**: {result.target}",
        f"- **时间**: {result.start_time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **耗时**: {result.elapsed()}  |  **请求数**: {result.request_count}",
        f"- **风险评分**: {result.risk_score()}/100  （{result.risk_grade()}）",
        f"- **风险分布**: CRITICAL {counts['CRITICAL']} · HIGH {counts['HIGH']} · "
        f"MEDIUM {counts['MEDIUM']} · LOW {counts['LOW']} · INFO {counts['INFO']}",
        "",
    ]
    chains = getattr(result, "chains", []) or []
    if chains:
        lines.append("## 攻击链\n")
        for ch in chains:
            lines.append(f"### [{ch['severity']}] {ch['name']}")
            for step in ch.get("steps", []):
                lines.append(f"- {step}")
            if ch.get("evidence"):
                lines.append(f"- 证据: `{str(ch['evidence'])[:200]}`")
            lines.append("")
    store = getattr(result, "store", None)
    if store is not None and store.count():
        lines.append("## 战利品\n")
        for line in store.summary(limit=20):
            lines.append(f"- {line}")
        lines.append("")
    groups = result.aggregated()
    dup_groups = [g for g in groups if g["count"] > 1]
    if dup_groups:
        saved = sum(g["count"] for g in dup_groups) - len(dup_groups)
        lines.append(f"## 聚合视图（{len(groups)} 组，合并 {saved} 条重复）\n")
        for g in dup_groups[:15]:
            more = f"（{len(g['urls'])} 个 URL）" if len(g["urls"]) > 1 else ""
            lines.append(f"- [{g['severity']}] {g['category']} ×{g['count']} "
                         f"{g['detail'][:80]}{more}")
        lines.append("")

    for sev in SEV_ORDER:
        items = result.by_severity(sev)
        if not items:
            continue
        lines.append(f"## {sev} ({len(items)})\n")
        seen_cat = set()
        for it in items:
            conf = f" _{it.confidence}_" if it.confidence != "确认" else ""
            lines.append(f"### [{it.category}] {it.detail}{conf}")
            if it.url:
                lines.append(f"- URL: `{it.url}`")
            if it.evidence:
                lines.append(f"- 证据: `{str(it.evidence)[:200]}`")
            if it.category not in seen_cat:
                lines.append(f"- 修复建议: {remediation.get(it.category)}")
                seen_cat.add(it.category)
            if getattr(it, "http_request", ""):
                lines.append("")
                lines.append("<details><summary>HTTP 请求</summary>\n")
                lines.append("```http")
                lines.append(it.http_request)
                lines.append("```\n")
                lines.append("</details>\n")
                lines.append("<details><summary>HTTP 响应</summary>\n")
                lines.append("```http")
                lines.append(it.http_response or "（无响应体）")
                lines.append("```\n")
                lines.append("</details>")
            lines.append("")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    raw(f"{Colors.GREEN}[+] Markdown 报告已保存: {path}{Colors.RESET}")


# ---------------------------------------------------------------- HTML
def _e(x) -> str:
    """HTML 转义（所有动态内容必须经过此函数）。"""
    return html.escape(str(x), quote=True)


def save_html(result: ScanResult, path: str, template: dict = None):
    tpl = _template(template)
    counts = result.summary()
    score = result.risk_score()
    grade = result.risk_grade()
    gcol = GRADE_COLOR.get(grade, "#8b949e")

    # 统计卡片
    stat_cards = ""
    for sev in SEV_ORDER:
        col = SEV_COLOR[sev]
        stat_cards += (
            f'<div class="card" style="border-top:3px solid {col}">'
            f'<div class="cnt" style="color:{col}">{counts[sev]}</div>'
            f'<div class="lbl">{sev}</div></div>'
        )

    # 按严重程度分组的区块
    sections = ""
    groups = result.aggregated()
    dup_groups = [g for g in groups if g["count"] > 1]
    if dup_groups:
        saved = sum(g["count"] for g in dup_groups) - len(dup_groups)
        agg_rows = ""
        for g in dup_groups[:20]:
            more = f"（{len(g['urls'])} 个 URL）" if len(g["urls"]) > 1 else ""
            agg_rows += (f'<tr><td>{_e(g["severity"])}</td><td>{_e(g["category"])}</td>'
                         f'<td>{_e(g["detail"][:80])}{_e(more)}</td>'
                         f'<td>{g["count"]}</td></tr>')
        sections += (f'<div class="sev-block"><h2 style="color:#8b949e">▶ 聚合视图 '
                     f'<span class="count">{len(groups)}</span>'
                     f'<span class="dim">（合并 {saved} 条重复命中）</span></h2>'
                     f'<table><thead><tr><th>等级</th><th>类别</th><th>结论</th>'
                     f'<th>次数</th></tr></thead><tbody>{agg_rows}</tbody></table></div>')

    for sev in SEV_ORDER:
        items = result.by_severity(sev)
        if not items:
            continue
        col = SEV_COLOR[sev]
        rows = ""
        cat_seen = set()
        for f in items:
            conf = "" if f.confidence == "确认" else f' <span class="conf">{_e(f.confidence)}</span>'
            rem = ""
            if f.category not in cat_seen:
                rem = f'<div class="rem">🛠 修复建议：{_e(remediation.get(f.category))}</div>'
                cat_seen.add(f.category)
            http_block = ""
            if getattr(f, "http_request", ""):
                http_block = (
                    '<details class="http"><summary>HTTP 请求 / 响应（点击展开复现）</summary>'
                    '<div class="httppair">'
                    '<pre class="req">' + _e(f.http_request) + '</pre>'
                    '<pre class="resp">' + _e(f.http_response or "（无响应体）") + '</pre>'
                    '</div></details>')
            rows += f"""
            <tr>
              <td class="cat">{_e(f.category)}</td>
              <td>{_e(f.detail)}{conf}
                  {f'<div class="evi">{_e(str(f.evidence)[:200])}</div>' if f.evidence else ''}
                  {http_block}
                  {rem}</td>
              <td class="mono">{_e(f.url) or '-'}</td>
            </tr>"""
        sections += f"""
        <div class="sev-block">
          <h2 style="color:{col}">▶ {sev} <span class="count">{len(items)}</span></h2>
          <table>
            <thead><tr><th style="width:15%">类别</th><th>描述 / 修复建议</th><th style="width:26%">URL</th></tr></thead>
            <tbody>{rows}</tbody>
          </table>
        </div>"""

    if not sections:
        sections = '<p class="empty">未发现任何问题。</p>'

    # v13：攻击链 + 战利品
    chain_html = ""
    chains = getattr(result, "chains", []) or []
    if chains:
        items_html = ""
        for ch in chains:
            steps = "".join(f'<li>{_e(s)}</li>' for s in ch.get("steps", []))
            ev = (f'<div class="evi">{_e(str(ch["evidence"])[:300])}</div>'
                  if ch.get("evidence") else "")
            col = SEV_COLOR.get(ch["severity"], "#8b949e")
            items_html += (f'<div class="chain" style="border-left:3px solid {col}">'
                           f'<h3 style="color:{col}">[{_e(ch["severity"])}] {_e(ch["name"])}</h3>'
                           f'<ol>{steps}</ol>{ev}</div>')
        chain_html = (f'<div class="sev-block"><h2 style="color:#ff7b72">'
                      f'▶ 攻击链 <span class="count">{len(chains)}</span></h2>'
                      f'{items_html}</div>')

    loot_html = ""
    store = getattr(result, "store", None)
    if store is not None and store.count():
        loot_rows = "".join(f"<li>{_e(line)}</li>" for line in store.summary(limit=20))
        loot_html = ('<div class="sev-block"><h2 style="color:#d2a8ff">▶ 战利品</h2>'
                     f'<ul class="loot">{loot_rows}</ul></div>')

    # 风险仪表（signature 元素）：环形进度
    circ = 2 * 3.14159 * 52
    dash = circ * (score / 100)
    doc_title = tpl["title"] or f"扫描报告 - {result.target}"
    h1_text = tpl["title"] or f"🔍 {__tool_version__} — 扫描报告"
    logo_html = (f'<div class="logo">{_e(tpl["logo_text"])}</div>'
                 if tpl["logo_text"] else "")
    org_html = (f' &nbsp;|&nbsp; 机构: {_e(tpl["org"])}' if tpl["org"] else "")
    footer_html = (_e(tpl["footer"]) if tpl["footer"] else
                   f'Generated by {_e(__tool_version__)} · Author: 火柴 · '
                   '<a href="https://github.com/huocai250">GitHub</a> · '
                   '仅供授权渗透测试与安全研究使用')

    html_doc = f"""<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(doc_title)}</title>
<style>
  :root {{ --bg:#0d1117; --panel:#161b22; --border:#30363d; --fg:#c9d1d9; --dim:#8b949e; }}
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ font-family:'Segoe UI',system-ui,Arial,sans-serif; background:var(--bg); color:var(--fg); line-height:1.5; }}
  header {{ background:var(--panel); padding:24px 40px; border-bottom:1px solid var(--border);
            display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:24px; }}
  .logo {{ color:{tpl["accent"]}; font-weight:800; letter-spacing:2px; margin-bottom:6px; }}
  .htext h1 {{ color:{tpl["accent"]}; font-size:1.5em; letter-spacing:.5px; }}
  .htext p {{ color:var(--dim); font-size:.88em; margin-top:6px; }}
  .htext a {{ color:{tpl["accent"]}; text-decoration:none; }}
  .gauge {{ position:relative; width:132px; height:132px; flex-shrink:0; }}
  .gauge svg {{ transform:rotate(-90deg); }}
  .gauge .val {{ position:absolute; inset:0; display:flex; flex-direction:column;
                 align-items:center; justify-content:center; }}
  .gauge .num {{ font-size:2em; font-weight:800; color:{gcol}; }}
  .gauge .grd {{ font-size:.8em; color:var(--dim); margin-top:2px; }}
  .stats {{ display:flex; gap:16px; padding:24px 40px; flex-wrap:wrap; }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:8px;
           padding:14px 22px; min-width:104px; text-align:center; }}
  .cnt {{ font-size:1.9em; font-weight:700; }}
  .lbl {{ font-size:.78em; color:var(--dim); margin-top:2px; letter-spacing:1px; }}
  main {{ padding:0 40px 48px; }}
  .sev-block {{ margin-bottom:34px; }}
  .sev-block h2 {{ font-size:1.05em; margin-bottom:12px; letter-spacing:.5px; }}
  .sev-block h2 .count {{ color:var(--dim); font-size:.8em; font-weight:400; }}
  table {{ width:100%; border-collapse:collapse; background:var(--panel);
           border:1px solid var(--border); border-radius:8px; overflow:hidden; }}
  th {{ background:#21262d; padding:11px 16px; text-align:left; font-size:.82em;
        color:var(--dim); border-bottom:1px solid var(--border); font-weight:600; }}
  td {{ padding:12px 16px; border-bottom:1px solid #21262d; font-size:.9em; vertical-align:top; }}
  tr:last-child td {{ border-bottom:none; }}
  tr:hover td {{ background:#1c2128; }}
  .cat {{ color:#79c0ff; font-weight:600; white-space:nowrap; }}
  .conf {{ font-size:.75em; color:#d29922; border:1px solid #d29922; border-radius:4px;
           padding:0 5px; margin-left:6px; }}
  .evi {{ font-family:ui-monospace,Consolas,monospace; font-size:.8em; color:var(--dim);
          margin-top:6px; word-break:break-all; background:#0d1117; padding:6px 8px;
          border-radius:5px; border:1px solid var(--border); }}
  .rem {{ margin-top:8px; font-size:.84em; color:#3fb950; border-left:2px solid #3fb950;
          padding-left:10px; }}
  .mono {{ font-family:ui-monospace,Consolas,monospace; font-size:.82em; word-break:break-all; color:var(--dim); }}
  .empty {{ padding:40px; text-align:center; color:var(--dim); }}
  .dim {{ color:var(--dim); font-weight:400; font-size:.8em; }}
  details.http {{ margin-top:10px; }}
  details.http summary {{ cursor:pointer; font-size:.82em; color:{tpl["accent"]}; user-select:none; }}
  details.http summary:hover {{ text-decoration:underline; }}
  .httppair {{ display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-top:8px; }}
  @media (max-width: 900px) {{ .httppair {{ grid-template-columns:1fr; }} }}
  .httppair pre {{ font-family:ui-monospace,Consolas,monospace; font-size:.74em;
                   background:#010409; border:1px solid var(--border); border-radius:6px;
                   padding:10px; max-height:320px; overflow:auto; white-space:pre-wrap;
                   word-break:break-all; color:#c9d1d9; }}
  .httppair pre.req {{ border-left:3px solid #d29922; }}
  .httppair pre.resp {{ border-left:3px solid #3fb950; }}
  .chain {{ background:var(--panel); border:1px solid var(--border); border-radius:6px;
            padding:14px 18px; margin-bottom:12px; }}
  .chain h3 {{ font-size:.95em; margin-bottom:8px; }}
  .chain ol {{ margin-left:20px; font-size:.88em; color:var(--fg); }}
  .loot {{ margin-left:20px; font-family:ui-monospace,Consolas,monospace; font-size:.85em; }}
  footer {{ text-align:center; padding:24px; color:#484f58; font-size:.8em; border-top:1px solid var(--border); }}
  footer a {{ color:{tpl["accent"]}; text-decoration:none; }}
  @media (max-width:640px) {{ header,.stats,main {{ padding-left:18px; padding-right:18px; }} }}
</style>
</head>
<body>
<header>
  <div class="htext">
    {logo_html}
    <h1>{_e(h1_text)}</h1>
    <p>目标: <strong>{_e(result.target)}</strong> &nbsp;|&nbsp;
       时间: {result.start_time.strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp;
       耗时: {result.elapsed()} &nbsp;|&nbsp; 请求: {result.request_count}{org_html} &nbsp;|&nbsp;
       作者: <a href="https://github.com/huocai250" target="_blank" rel="noopener">火柴 @huocai250</a></p>
  </div>
  <div class="gauge">
    <svg width="132" height="132">
      <circle cx="66" cy="66" r="52" fill="none" stroke="#21262d" stroke-width="10"/>
      <circle cx="66" cy="66" r="52" fill="none" stroke="{gcol}" stroke-width="10"
              stroke-linecap="round" stroke-dasharray="{dash:.1f} {circ:.1f}"/>
    </svg>
    <div class="val"><span class="num">{score}</span><span class="grd">{grade} · /100</span></div>
  </div>
</header>
<div class="stats">{stat_cards}</div>
<main>{chain_html}{loot_html}{sections}</main>
<footer>{footer_html}</footer>
</body>
</html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    raw(f"{Colors.GREEN}[+] HTML 报告已保存: {path}{Colors.RESET}")


# ---------------------------------------------------------------- SARIF
_SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
                "LOW": "note", "INFO": "note"}


def _rule_name(category: str) -> str:
    """分类名 -> SARIF 规则 id（ASCII，便于被 GitHub 归并）。"""
    table = {
        "SQL 注入": "sqli", "XSS": "xss", "SSRF": "ssrf", "XXE 注入": "xxe",
        "文件包含": "lfi", "命令注入": "rce", "文件上传": "upload",
        "路径穿越": "traversal", "开放重定向": "open-redirect",
        "CRLF 注入": "crlf", "CSRF": "csrf", "CORS": "cors",
        "安全头缺失": "missing-headers", "Cookie 安全": "insecure-cookie",
        "SSL/TLS": "tls", "JWT 安全": "jwt", "敏感信息泄露": "secret-leak",
        "文件暴露": "exposed-file", "目录枚举": "dir-listing",
        "超级管理员提权": "privesc",
    }
    if category in table:
        return table[category]
    ascii_slug = "".join(ch if ch.isascii() and ch.isalnum() else "-"
                         for ch in category).strip("-").lower()
    return ascii_slug or "finding"


def save_sarif(result: ScanResult, path: str, redact: bool = False):
    """导出 SARIF 2.1.0，可直接被 GitHub Code Scanning / DefectDojo 消化。

    默认不脱敏（证据/报文原样保留，便于复现）；显式 redact=True
    （CLI --redact）才抹掉 Authorization/Cookie/密码/令牌等。
    """
    rules, seen = [], set()
    results = []
    for f in result.findings:
        rid = _rule_name(f.category)
        if rid not in seen:
            seen.add(rid)
            rules.append({
                "id": rid,
                "name": rid.replace("-", " ").title().replace(" ", ""),
                "shortDescription": {"text": f.category},
                "fullDescription": {"text": remediation.get(f.category) or f.category},
                "helpUri": "https://github.com/huocai250/Webscanner",
                "properties": {"tags": ["security", owasp_of(f.category) or "web"],
                               "precision": "high" if f.confidence == "确认" else "medium"},
            })
        uri = f.url or result.target
        loc = {"physicalLocation": {"artifactLocation": {
            "uri": _redact_text(uri) if redact else uri}}}
        msg = _redact_text(f.detail) if redact else f.detail
        if f.evidence:
            msg += " | 证据: " + (_redact_text(str(f.evidence)[:200]) if redact
                                        else str(f.evidence)[:200])
        props = {"confidence": f.confidence,
                 "severity": f.severity, "owasp": owasp_of(f.category)}
        if getattr(f, "http_request", ""):
            props["httpRequest"] = (f.http_request[:4000] if not redact
                                    else _redact_text(f.http_request[:4000]))
            props["httpResponse"] = (f.http_response[:4000] if not redact
                                     else _redact_text(f.http_response[:4000]))
        results.append({
            "ruleId": rid,
            "level": _SARIF_LEVEL.get(f.severity, "note"),
            "message": {"text": msg},
            "locations": [loc],
            "properties": props,
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "WebVulnScanner", "informationUri":
                                "https://github.com/huocai250/Webscanner",
                                "version": __tool_version__.split("v")[-1],
                                "rules": rules}},
            "results": results,
            "properties": {"target": result.target, "riskScore": result.risk_score(),
                           "riskGrade": result.risk_grade()},
        }],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    raw(f"{Colors.GREEN}[+] SARIF 报告已保存: {path}{Colors.RESET}")
    return path


# PII 类（证据脱敏之外报告层再补）：手机号/邮箱/长串令牌
_PII_PATTERNS = [
    (re.compile(r"\b[A-Za-z0-9]{28,}\b"), "***"),
    (re.compile(r"\b1[3-9]\d{9}\b"), "1**********"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]{2,}\b"), "***@***"),
]


def _redact_text(text: str) -> str:
    """把凭据类内容抹掉（报告会被转发、贴群）。

    凭据部分统一走 core.evidence.redact（头/JSON/XML/表单/JWT/
    URL 口令一套规则）：此前报告层自维护一份弱规则，
    {"password": "x"} 这类 JSON 写法直接漏过 --redact。
    仅在 --redact 时调用，默认原样保留。
    """
    out = _evidence_redact(text or "")
    for pat, rep in _PII_PATTERNS:
        try:
            out = pat.sub(rep, out)
        except Exception:
            continue
    return out


# ---------------------------------------------------------------- PDF
def save_pdf(result: ScanResult, path: str, template: dict = None):
    """导出 PDF 报告（零依赖，见 utils.pdf_writer）。

    结构：封面（标题/机构/目标/评分/分布）→ 聚合去重视图 →
    攻击链 → 按严重程度分组的发现（含修复建议）。
    template 同 save_html：title/org/logo_text/footer/accent。
    """
    from utils.pdf_writer import PdfDoc
    tpl = _template(template)
    accent = _hex_rgb(tpl["accent"])
    counts = result.summary()
    score = result.risk_score()
    grade = result.risk_grade()
    title = tpl["title"] or f"{__tool_version__} 扫描报告"

    doc = PdfDoc(title=title,
                 footer=tpl["footer"] or f"{__tool_version__} · 仅供授权渗透测试与安全研究使用")
    if tpl["logo_text"]:
        doc.heading(tpl["logo_text"], size=13, color=accent, space_before=30)
    doc.heading(title, size=22, color=accent, space_before=18)
    doc.rule(color=accent)
    if tpl["org"]:
        doc.paragraph(f"机构：{tpl['org']}", size=12)
    doc.paragraph(f"目标：{result.target}", size=12)
    doc.paragraph(f"时间：{result.start_time.strftime('%Y-%m-%d %H:%M:%S')}"
                  f"    耗时：{result.elapsed()}    请求数：{result.request_count}")
    doc.paragraph(f"风险评分：{score}/100（{grade}）", size=14,
                  color=_hex_rgb(GRADE_COLOR.get(grade, "#8b949e")))
    doc.paragraph("风险分布：" + " · ".join(
        f"{sev} {counts[sev]}" for sev in SEV_ORDER))
    if getattr(result, "suppressed", 0):
        doc.paragraph(f"已过滤 {result.suppressed} 条低于 "
                      f"{getattr(result, 'min_severity', 'MEDIUM')} 的发现",
                      size=9.5, color=(0.45, 0.45, 0.45))

    groups = result.aggregated()
    dup_groups = [g for g in groups if g["count"] > 1]
    if dup_groups:
        saved = sum(g["count"] for g in dup_groups) - len(dup_groups)
        doc.heading(f"聚合视图（{len(groups)} 组，合并 {saved} 条重复命中）",
                    size=14, color=accent)
        for g in dup_groups:
            more = f"（{len(g['urls'])} 个 URL）" if len(g["urls"]) > 1 else ""
            doc.paragraph(f"[{g['severity']}] {g['category']} ×{g['count']} "
                          f"{g['detail']}{more}", size=10)
            for u in g["urls"][:5]:
                doc.paragraph(u, size=9, indent=14, color=(0.4, 0.4, 0.4))

    chains = getattr(result, "chains", []) or []
    if chains:
        doc.heading(f"攻击链（{len(chains)}）", size=14, color=accent)
        for ch in chains:
            doc.paragraph(f"[{ch['severity']}] {ch['name']}", size=11)
            for step in ch.get("steps", []):
                doc.paragraph(f"→ {step}", size=10, indent=14)
            if ch.get("evidence"):
                doc.paragraph(f"证据：{str(ch['evidence'])[:200]}",
                              size=9.5, indent=14, color=(0.4, 0.4, 0.4))

    if not result.findings:
        doc.heading("未发现任何问题。", size=13, color=accent)
    for sev in SEV_ORDER:
        items = result.by_severity(sev)
        if not items:
            continue
        doc.heading(f"{sev}（{len(items)}）", size=14,
                    color=_hex_rgb(SEV_COLOR[sev]))
        seen_cat = set()
        for it in items:
            conf = f"（{it.confidence}）" if it.confidence != "确认" else ""
            doc.paragraph(f"[{it.category}] {it.detail}{conf}", size=11)
            if it.url:
                doc.paragraph(f"URL：{it.url}", size=9.5, indent=14,
                              color=(0.4, 0.4, 0.4))
            if it.evidence:
                doc.paragraph(f"证据：{str(it.evidence)[:300]}", size=9.5,
                              indent=14, color=(0.4, 0.4, 0.4))
            if it.category not in seen_cat:
                doc.paragraph(f"修复建议：{remediation.get(it.category)}",
                              size=9.5, indent=14, color=(0.15, 0.5, 0.25))
                seen_cat.add(it.category)
            doc.spacer(4)

    doc.save(path)
    raw(f"{Colors.GREEN}[+] PDF 报告已保存: {path}{Colors.RESET}")
    return path
