"""
自定义 YAML 规则（E22）：写规则、不写代码地扩展检测。

与 templates/ 的 nuclei 风格签名（core/template_engine.py）分工：
模板是内置签名库；这里是给使用者自己加的轻量规则，语法刻意更小，
一条规则 = 一次只读请求 + 一组匹配器，命中即报一条发现。

规则文件（.yaml/.yml，可放多条；示例见 rules/examples.yaml）：

    rules:
      - id: my-admin-panel            # 必填，唯一
        name: 自定义后台路径暴露        # 必填，报告里显示
        severity: medium              # info/low/medium/high/critical
        category: 配置错误             # 可选，默认 配置错误
        enabled: true                 # 可选，默认 true
        request:
          method: GET                 # 只允许 GET/HEAD/OPTIONS（只读检测）
          path: /my-admin/            # 必须是站内相对路径
          headers: {X-Probe: "1"}     # 可选；身份/伪造类头会被拒绝
          params: {debug: "1"}        # 可选，拼到 query
        matchers_condition: and       # and（默认）/ or
        matchers:
          - {type: status, status: [200]}
          - {type: word, words: ["后台管理"], condition: or}
          - {type: regex, part: body, regex: "version:\\\\s*[0-9.]+"}
          - {type: header, name: X-Powered-By, contains: PHP}
          - {type: absent, words: ["login", "登录"]}   # 这些词都不出现
        detail: 发现了什么（可选，默认用 name）
        remediation: 怎么修（可选，附在证据里）

也接受顶层直接是规则列表、或单条规则对象。

安全边界（纯检测、无害验证）：
  - 不执行规则里的任何代码，只做声明式匹配；
  - 方法只允许 GET/HEAD/OPTIONS，路径只允许站内相对路径
    （拒绝绝对 URL、协议相对 //host、.. 穿越段）；
  - 请求头拒绝 Host/Cookie/Authorization/Origin/X-Forwarded-* 等
    身份与伪造类头（那是主动探针，不是自定义规则该做的事）；
  - 被动模式（passive）下只跑 path 为 / 且无自定义头的规则，
    且只看基线响应、不发新请求；猜路径规则一律跳过；
  - no-exploit 不影响本模块：规则本身就没有利用动作。
  - 正则长度/响应匹配长度有上限，避免灾难性回溯拖死扫描。

加载入口：load_rules(paths) -> (rules, errors)；校验不过的规则
进 errors 并被跳过，不会让整批规则陪葬。执行入口 run_rules(scanner,
rules) 供 modules/custom_rules.py 调用；evaluate(rule, resp) 是
纯函数，方便单测与复用。

Author: 火柴 | GitHub: huocai250
"""
import glob
import os
import re
from urllib.parse import urlencode

try:
    import yaml
    _HAS_YAML = True
except ImportError:                     # requirements 里有 PyYAML，缺失则降级
    yaml = None
    _HAS_YAML = False

SEVERITIES = {"info": "INFO", "low": "LOW", "medium": "MEDIUM",
              "high": "HIGH", "critical": "CRITICAL"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
FORBIDDEN_HEADERS = {"host", "cookie", "authorization", "proxy-authorization",
                     "origin", "referer", "x-forwarded-for", "x-forwarded-host",
                     "x-forwarded-server", "x-host", "x-original-url",
                     "x-rewrite-url", "forwarded"}
MATCHER_TYPES = {"status", "word", "regex", "header", "absent"}
MAX_REGEX_LEN = 500
MAX_BODY_MATCH = 512 * 1024
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def _as_list(v):
    if v is None or v == "":
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]


def validate_rule(rule) -> list:
    """校验一条规则，返回问题列表（空 = 合法）。"""
    p = []
    if not isinstance(rule, dict):
        return ["规则不是对象"]
    rid = rule.get("id") or ""
    if not _ID_RE.match(str(rid)):
        p.append(f"id 非法或缺失: {rid!r}")
    if not str(rule.get("name") or "").strip():
        p.append("缺 name")
    sev = str(rule.get("severity") or "medium").lower()
    if sev not in SEVERITIES:
        p.append(f"severity 非法: {sev!r}（可选 {'/'.join(SEVERITIES)}）")
    req = rule.get("request") or {}
    if not isinstance(req, dict):
        p.append("request 不是对象")
        req = {}
    method = str(req.get("method") or "GET").upper()
    if method not in SAFE_METHODS:
        p.append(f"method 只允许 {'/'.join(sorted(SAFE_METHODS))}（只读检测）: {method}")
    path = str(req.get("path") or "/")
    if "://" in path or path.startswith("//") or "\\" in path:
        p.append(f"path 必须是站内相对路径: {path!r}")
    # Windows 反斜杠同样是路径分隔符，校验前先归一化，防 ..\ 穿越漏检
    if ".." in path.replace("\\", "/").split("/"):
        p.append(f"path 不允许 .. 段: {path!r}")
    headers = req.get("headers") or {}
    if not isinstance(headers, dict):
        p.append("request.headers 不是对象")
    else:
        for k in headers:
            if str(k).lower() in FORBIDDEN_HEADERS:
                p.append(f"请求头 {k} 被拒绝（身份/伪造类头不属于自定义规则）")
    matchers = rule.get("matchers")
    if not isinstance(matchers, list) or not matchers:
        p.append("缺 matchers（至少一个匹配器）")
    else:
        for i, m in enumerate(matchers):
            if not isinstance(m, dict):
                p.append(f"matchers[{i}] 不是对象")
                continue
            t = str(m.get("type") or "").lower()
            if t not in MATCHER_TYPES:
                p.append(f"matchers[{i}].type 非法: {t!r}")
            elif t == "status" and not _as_list(m.get("status")):
                p.append(f"matchers[{i}] status 匹配器缺 status 列表")
            elif t in ("word", "absent") and not _as_list(m.get("words")):
                p.append(f"matchers[{i}] {t} 匹配器缺 words")
            elif t == "regex":
                pats = _as_list(m.get("regex"))
                if not pats:
                    p.append(f"matchers[{i}] regex 匹配器缺 regex")
                for pat in pats:
                    if len(str(pat)) > MAX_REGEX_LEN:
                        p.append(f"matchers[{i}] 正则过长（>{MAX_REGEX_LEN}）")
                    else:
                        try:
                            re.compile(str(pat))
                        except re.error as e:
                            p.append(f"matchers[{i}] 正则编译失败: {e}")
            elif t == "header" and not (m.get("name") or m.get("contains")):
                p.append(f"matchers[{i}] header 匹配器缺 name/contains")
    cond = str(rule.get("matchers_condition")
               or rule.get("matchers-condition") or "and").lower()
    if cond not in ("and", "or"):
        p.append(f"matchers_condition 只允许 and/or: {cond!r}")
    return p


def _normalize(rule) -> dict:
    req = rule.get("request") or {}
    return {
        "id": str(rule["id"]), "name": str(rule["name"]),
        "severity": SEVERITIES[str(rule.get("severity") or "medium").lower()],
        "category": str(rule.get("category") or "配置错误"),
        "enabled": rule.get("enabled", True) is not False,
        "method": str(req.get("method") or "GET").upper(),
        "path": str(req.get("path") or "/"),
        "headers": {str(k): str(v) for k, v in (req.get("headers") or {}).items()},
        "params": {str(k): str(v) for k, v in (req.get("params") or {}).items()},
        "matchers": rule.get("matchers") or [],
        "condition": str(rule.get("matchers_condition")
                         or rule.get("matchers-condition") or "and").lower(),
        "detail": str(rule.get("detail") or rule["name"]),
        "remediation": str(rule.get("remediation") or ""),
    }


def parse_rules(data, source="<memory>"):
    """把已解析的 YAML 数据拆成 (合法规则, 错误列表)。"""
    if isinstance(data, dict) and "rules" in data:
        items = data["rules"]
    elif isinstance(data, list):
        items = data
    elif isinstance(data, dict) and data.get("id"):
        items = [data]
    else:
        return [], [f"{source}: 顶层应为 rules 列表 / 规则列表 / 单条规则"]
    if not isinstance(items, list):
        return [], [f"{source}: rules 不是列表"]
    rules, errors, seen = [], [], set()
    for item in items:
        problems = validate_rule(item)
        label = (item.get("id") if isinstance(item, dict) else None) or "?"
        if problems:
            errors.append(f"{source} 规则 {label}: {'; '.join(problems)}")
            continue
        rule = _normalize(item)
        if rule["id"] in seen:
            errors.append(f"{source} 规则 id 重复: {rule['id']}")
            continue
        seen.add(rule["id"])
        rules.append(rule)
    return rules, errors


def load_rules(paths) -> tuple:
    """从文件/目录列表加载规则。目录只读其下 *.yaml/*.yml（不递归）。"""
    if not _HAS_YAML:
        return [], ["缺 PyYAML（pip install pyyaml），YAML 规则已跳过"]
    files = []
    for path in _as_list(paths):
        if os.path.isdir(path):
            files += sorted(glob.glob(os.path.join(path, "*.yaml"))
                            + glob.glob(os.path.join(path, "*.yml")))
        elif os.path.isfile(path):
            files.append(path)
    rules, errors, seen = [], [], set()
    for f in files:
        try:
            with open(f, encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
        except Exception as e:                       # noqa: BLE001
            errors.append(f"{f}: 读取/解析失败 {e}")
            continue
        got, errs = parse_rules(data, source=f)
        errors += errs
        for rule in got:
            if rule["id"] in seen:
                errors.append(f"{f}: 规则 id 与先前文件重复: {rule['id']}")
                continue
            seen.add(rule["id"])
            rules.append(rule)
    return rules, errors


# ---------------------------------------------------------------- 匹配
def _header_text(headers) -> str:
    return "\n".join(f"{k}: {v}" for k, v in (headers or {}).items())


def _match_one(m, status, body, headers) -> bool:
    t = str(m.get("type") or "").lower()
    ci = m.get("case_insensitive", m.get("case-insensitive", True)) is not False
    hay_body = body.lower() if ci else body
    if t == "status":
        return status in {int(s) for s in _as_list(m.get("status"))
                          if str(s).isdigit()}
    if t in ("word", "absent"):
        part = str(m.get("part") or "body").lower()
        hay = _header_text(headers) if part == "header" else body
        if ci:
            hay = hay.lower()
        words = [str(w).lower() if ci else str(w) for w in _as_list(m.get("words"))]
        hits = [w in hay for w in words]
        if t == "absent":
            return not any(hits)
        return all(hits) if str(m.get("condition") or "or").lower() == "and" \
            else any(hits)
    if t == "regex":
        part = str(m.get("part") or "body").lower()
        hay = _header_text(headers) if part == "header" else body
        flags = re.IGNORECASE if ci else 0
        hits = [bool(re.search(str(pat), hay, flags))
                for pat in _as_list(m.get("regex"))]
        return all(hits) if str(m.get("condition") or "or").lower() == "and" \
            else any(hits)
    if t == "header":
        name = str(m.get("name") or "").lower()
        contains = str(m.get("contains") or "")
        for k, v in (headers or {}).items():
            if name and str(k).lower() != name:
                continue
            if not contains:
                return True
            if (contains.lower() in str(v).lower()) if ci else (contains in str(v)):
                return True
        return False
    return False


def evaluate(rule, resp) -> bool:
    """纯函数：规则对一个响应（status_code/text/headers）是否命中。"""
    if resp is None:
        return False
    body = (getattr(resp, "text", "") or "")[:MAX_BODY_MATCH]
    headers = getattr(resp, "headers", {}) or {}
    results = [_match_one(m, getattr(resp, "status_code", 0), body, headers)
               for m in rule["matchers"]]
    if not results:
        return False
    return all(results) if rule.get("condition") == "and" else any(results)


def is_passive_safe(rule) -> bool:
    """被动模式可跑的规则：只看首页基线、无自定义头、无额外参数。"""
    return (rule["method"] == "GET" and rule["path"] in ("", "/")
            and not rule["headers"] and not rule["params"])


def run_rules(scanner, rules) -> int:
    """在扫描器上下文里执行规则，命中经 scanner.add 上报。返回命中数。

    scanner 需提供 config.passive / target / baseline() / probe_get() /
    request() / add()（即 BaseScanner）。猜路径 GET 走 probe_get
    （框架层在被动模式拦截）；这里再显式守一道被动边界。
    """
    passive = bool(getattr(scanner.config, "passive", False))
    hits = 0
    for rule in rules:
        if not rule.get("enabled", True):
            continue
        if passive and not is_passive_safe(rule):
            continue
        path = rule["path"] if rule["path"].startswith("/") else "/" + rule["path"]
        url = scanner.target + path
        if rule["params"]:
            url += ("&" if "?" in url else "?") + urlencode(rule["params"])
        if passive or (path == "/" and rule["method"] == "GET"
                       and not rule["headers"] and not rule["params"]):
            resp = scanner.baseline(scanner.target)
            url = scanner.target
        elif rule["method"] == "GET" and not rule["headers"]:
            resp = scanner.probe_get(url)
        else:
            resp = scanner.request(rule["method"], url,
                                   headers=rule["headers"] or None,
                                   allow_redirects=False)
        if evaluate(rule, resp):
            evidence = f"规则 {rule['id']} 命中 {rule['method']} {path}" \
                       f"（HTTP {resp.status_code}）"
            if rule.get("remediation"):
                evidence += f"；修复建议：{rule['remediation']}"
            scanner.add(rule["category"], rule["severity"], rule["detail"],
                        evidence=evidence, url=url, confidence="疑似",
                        tag=f"yamlrule:{rule['id']}")
            hits += 1
    return hits


def default_rules_dir() -> str:
    """仓库根 rules/（示例规则所在目录）。"""
    return os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "rules")
