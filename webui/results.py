"""
Web UI 结果筛选 / 队列视图 / 报告预览（纯函数，无 Flask 依赖）。

app.py 的路由只做参数解析与 jsonify，逻辑都在这里，方便无 Flask 单测：
  - filter_findings(): 按 severity / module / category / confidence /
    min_severity / 关键字 q 筛选 + 分页。Finding 本身不带 module 字段，
    module 由 category 映射（显式带 module 的发现优先用其值），
    映射表与 core/registry 的模块名对齐，未知类别归 "other"。
  - findings_facets(): 各维度计数，给前端筛选项与 API 消费者。
  - queue_view(): 把 taskqueue 的 counts/snapshot 加工成可视化视图模型
    （排队位置文案、前方任务数、等待/运行秒数、进度条百分比）。
  - render_preview_page(): HTML 报告内嵌预览页（工具栏 + iframe 内嵌
    /report/<sid>，sandbox 禁脚本）；render_inline_preview(): 无报告文件
    时用内存 findings 生成的内嵌预览表。
Author: 火柴 | GitHub: huocai250
"""
import html
import time

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEV_RANK = {s: len(SEVERITIES) - i for i, s in enumerate(SEVERITIES)}

# category（core/categories.py 规范名）-> 产出它的主要模块名。
# 一个类别可能由多个模块产出，这里取最主要的那个供筛选归组；
# 发现 dict 若自带 "module" 字段则以其为准。
CATEGORY_MODULE = {
    "SQL 注入": "sqli", "NoSQL 注入": "nosqli", "LDAP 注入": "ldapi",
    "XPath 注入": "xpathi", "XSS": "xss", "SSTI": "xss",
    "表达式注入": "eli", "SSI 注入": "ssi", "文件包含": "lfi",
    "命令注入": "sqli", "路径穿越": "traversal", "XXE 注入": "xxe",
    "SSRF": "ssrf", "Log4Shell": "log4shell", "文件上传": "upload",
    "原型链污染": "prototype", "开放重定向": "redirect",
    "CRLF 注入": "crlf", "邮件头注入": "headerinj",
    "Host 头注入": "hostheader", "HTTP 方法": "methods",
    "动词篡改": "verbtamper", "参数污染": "hpp", "GraphQL": "graphql",
    "OAuth 配置": "oauthmisconfig", "会话固定": "session",
    "信息泄露": "misconfig", "敏感信息泄露": "sensitive",
    "文件暴露": "sensitive", "源码泄露": "sourcecode",
    "调试端点": "debugendpoints", "JS 密钥": "jssecrets",
    "PII 数据": "pii", "API 文档": "apidocs", "API 规范": "apispec",
    "反序列化": "deserial", "子域名接管": "takeover",
    "安全头缺失": "headers", "安全头策略": "headerpolicy",
    "SSL/TLS": "ssl", "Cookie 安全": "session", "CSP 配置": "csp",
    "CORS": "cors", "CSRF": "csrf", "点击劫持": "headers",
    "缓存策略": "cache", "配置错误": "misconfig",
    "信息收集": "info", "技术栈": "fingerprint", "WAF 检测": "waf",
    "端口扫描": "ports", "子域名枚举": "subdomain",
    "目录枚举": "dirbust", "robots/well-known": "wellknown",
    "越权": "authz", "越权访问": "authz", "备份文件暴露": "backupfiles",
    "限流缺失": "ratelimit", "批量赋值": "massassign",
    "自定义规则": "yamlrules", "PoC 验证": "poc", "PoC验证": "poc",
    "JWT 安全": "jwt", "CSV 公式注入": "csvi", "缓存投毒": "cachepoison",
    "缓存欺骗": "cachedeception", "WebSocket": "websocket",
    "HTTP 请求走私": "httpsmuggling", "前端安全": "frontend",
    "CMS 专项": "cms", "版本漏洞": "cveversion",
}

STATE_LABELS = {"queued": "排队中", "running": "运行中", "done": "完成",
                "error": "出错", "cancelled": "已取消"}


def module_of(finding) -> str:
    explicit = str(finding.get("module") or "").strip().lower()
    if explicit:
        return explicit
    return CATEGORY_MODULE.get(finding.get("category", ""), "other")


def _parse_severities(value):
    """'high,CRITICAL' / ['high'] / None -> set 或 None；非法抛 ValueError。"""
    if value is None or value == "":
        return None
    items = value if isinstance(value, (list, tuple, set)) else \
        str(value).split(",")
    out = set()
    for item in items:
        sev = str(item).strip().upper()
        if not sev:
            continue
        if sev not in _SEV_RANK:
            raise ValueError(
                f"非法 severity: {item}（可选 {','.join(SEVERITIES)}）")
        out.add(sev)
    return out or None


def _parse_multi(value):
    if value is None or value == "":
        return None
    items = value if isinstance(value, (list, tuple, set)) else \
        str(value).split(",")
    out = {str(i).strip().lower() for i in items if str(i).strip()}
    return out or None


def enrich(finding) -> dict:
    """给发现 dict 补 module 字段（不改原 dict）。"""
    out = dict(finding)
    out["module"] = module_of(finding)
    return out


def filter_findings(findings, severity=None, module=None, category=None,
                    confidence=None, min_severity=None, query=None,
                    limit=None, offset=0):
    """筛选 + 分页。返回 (page, total)，page 内发现已补 module。

    severity/module/category/confidence 支持逗号分隔多值；
    query 在 category/detail/evidence/url 里做大小写不敏感子串匹配；
    结果按 severity 降序、category、url 稳定排序（与报告一致）。
    """
    sevs = _parse_severities(severity)
    floor = _parse_severities(min_severity)
    floor_rank = min(_SEV_RANK[s] for s in floor) if floor else None
    modules = _parse_multi(module)
    categories = _parse_multi(category)
    confidences = _parse_multi(confidence)
    q = str(query or "").strip().lower()

    matched = []
    for f in findings or []:
        sev = str(f.get("severity", "")).upper()
        if sevs and sev not in sevs:
            continue
        if floor_rank is not None and _SEV_RANK.get(sev, 0) < floor_rank:
            continue
        if modules and module_of(f) not in modules:
            continue
        if categories and str(f.get("category", "")).lower() not in categories:
            continue
        if confidences and \
                str(f.get("confidence", "")).lower() not in confidences:
            continue
        if q:
            blob = " ".join(str(f.get(k, "")) for k in
                            ("category", "detail", "evidence", "url")).lower()
            if q not in blob:
                continue
        matched.append(enrich(f))
    matched.sort(key=lambda f: (-_SEV_RANK.get(
        str(f.get("severity", "")).upper(), 0),
        f.get("category", ""), f.get("url", ""), f.get("detail", "")))
    total = len(matched)
    offset = max(0, int(offset or 0))
    if limit is None:
        return matched[offset:], total
    limit = max(0, int(limit))
    return matched[offset:offset + limit], total


def findings_facets(findings) -> dict:
    """severity/module/category 三个维度的计数（筛选 UI 与 API 用）。"""
    facets = {"severity": {s: 0 for s in SEVERITIES}, "module": {},
              "category": {}}
    for f in findings or []:
        sev = str(f.get("severity", "")).upper()
        if sev in facets["severity"]:
            facets["severity"][sev] += 1
        mod = module_of(f)
        facets["module"][mod] = facets["module"].get(mod, 0) + 1
        cat = f.get("category", "")
        facets["category"][cat] = facets["category"].get(cat, 0) + 1
    return facets


# ------------------------------------------------------------------ 队列视图
def queue_view(counts, jobs, now=None) -> dict:
    """taskqueue counts+snapshot -> 可视化视图模型（位置/状态/进度/耗时）。"""
    now = time.time() if now is None else now
    view_jobs = []
    for job in jobs or []:
        status = job.get("status", "")
        position = job.get("position")
        queued_at = job.get("queued_at")
        started_at = job.get("started_at")
        finished_at = job.get("finished_at")
        wait = None
        if queued_at is not None:
            wait = round(max(0.0, (started_at or finished_at or now)
                             - queued_at), 1)
        run = None
        if started_at is not None:
            run = round(max(0.0, (finished_at or now) - started_at), 1)
        label = STATE_LABELS.get(status, status)
        if status == "queued" and position:
            label = f"排队中（第 {position} 位）"
        view_jobs.append({
            **job,
            "state_label": label,
            "ahead": (position - 1) if (status == "queued" and position)
                     else 0,
            "wait_seconds": wait,
            "run_seconds": run,
            "progress_bar": max(0, min(100, int(job.get("percent") or 0))),
        })
    counts = dict(counts or {})
    summary = (f"运行 {counts.get('running', 0)}/"
               f"{counts.get('max_concurrent', '?')} · "
               f"排队 {counts.get('queued', 0)}/"
               f"{counts.get('max_queue', '?')} · "
               f"完成 {counts.get('done', 0)} · "
               f"出错 {counts.get('error', 0)} · "
               f"取消 {counts.get('cancelled', 0)}")
    return {"counts": counts, "jobs": view_jobs, "summary": summary}


# ------------------------------------------------------------------ 报告预览
_PREVIEW_CSS = (
    "body{margin:0;font-family:-apple-system,Segoe UI,Roboto,"
    "'PingFang SC','Microsoft YaHei',sans-serif;background:#0d1117;"
    "color:#e6edf3}.bar{display:flex;gap:14px;align-items:center;"
    "padding:10px 16px;background:#161b22;border-bottom:1px solid #30363d;"
    "font-size:13px}.bar a{color:#58a6ff}iframe{width:100%;"
    "height:calc(100vh - 45px);border:0;background:#fff}"
    "table{width:calc(100% - 32px);margin:16px;border-collapse:collapse;"
    "font-size:13px}th,td{text-align:left;padding:7px 9px;"
    "border-bottom:1px solid #30363d;vertical-align:top}"
    ".mut{color:#8b949e}.evi{font-family:ui-monospace,monospace;"
    "font-size:11px;word-break:break-all}")


def render_preview_page(sid, report_url, total_findings=None) -> str:
    """报告内嵌预览页：工具栏 + iframe 内嵌完整 HTML 报告。

    iframe 带 sandbox（禁脚本/禁顶层导航），报告里的任何脚本都跑不起来；
    sid/report_url 全部转义，杜绝把参数拼进 HTML 造成注入。
    """
    sid_e = html.escape(str(sid), quote=True)
    url_e = html.escape(str(report_url), quote=True)
    total = (f" · 发现 {int(total_findings)} 项"
             if total_findings is not None else "")
    return f"""<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>报告预览 {sid_e}</title><style>{_PREVIEW_CSS}</style></head><body>
<div class="bar"><b>📄 报告预览</b><span class="mut">任务 {sid_e}{total}</span>
<a href="{url_e}" target="_blank" rel="noopener">在新窗口打开完整报告</a>
<a href="/">返回控制台</a></div>
<iframe src="{url_e}" sandbox="" title="HTML 报告预览"></iframe>
</body></html>"""


def render_inline_preview(sid, findings, target="") -> str:
    """无报告文件时的内嵌预览：用内存 findings 直接渲染表格页。"""
    sid_e = html.escape(str(sid), quote=True)
    target_e = html.escape(str(target or ""), quote=True)
    rows = []
    for f in findings or []:
        rows.append(
            "<tr><td>{sev}</td><td>{cat}</td><td>{mod}</td>"
            "<td>{detail}{evi}</td><td class='evi'>{url}</td></tr>".format(
                sev=html.escape(str(f.get("severity", ""))),
                cat=html.escape(str(f.get("category", ""))),
                mod=html.escape(module_of(f)),
                detail=html.escape(str(f.get("detail", ""))),
                evi=(f"<div class='evi mut'>"
                     f"{html.escape(str(f.get('evidence', '')))}</div>"
                     if f.get("evidence") else ""),
                url=html.escape(str(f.get("url", "")))))
    body = "".join(rows) or \
        "<tr><td colspan='5' class='mut'>无发现</td></tr>"
    return f"""<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>报告预览 {sid_e}</title><style>{_PREVIEW_CSS}</style></head><body>
<div class="bar"><b>📄 报告预览（内嵌）</b>
<span class="mut">任务 {sid_e} · {target_e} · 发现 {len(findings or [])} 项</span>
<a href="/">返回控制台</a></div>
<table><thead><tr><th>等级</th><th>类别</th><th>模块</th><th>问题</th>
<th>URL</th></tr></thead><tbody>{body}</tbody></table>
</body></html>"""
