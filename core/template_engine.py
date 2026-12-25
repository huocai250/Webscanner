"""
模板引擎（nuclei 风格 YAML 签名）
Author: 火柴 | GitHub: huocai250

从 templates/ 目录加载 YAML/JSON 模板，每个模板描述一次或多次 HTTP 请求
及匹配规则（status / word / regex / header），命中即产生一条发现。
用户可自行添加模板，无需改代码即可扩展检测规则（--templates DIR）。

安全边界：模板只做「请求 + 匹配」式的**检测**，不含利用逻辑；本引擎不执行
模板中的任何代码，仅按声明式规则匹配响应。
"""
import os
import re
import glob

try:
    import yaml
    _HAS_YAML = True
except ImportError:
    _HAS_YAML = False

import json

SEV_MAP = {
    "info": "INFO", "low": "LOW", "medium": "MEDIUM",
    "high": "HIGH", "critical": "CRITICAL",
}

# 只判断「请求成功」而不看内容的 matcher 类型：
# status/size 恒弱；header 若只写了 headers 名单（仅判存在）也算弱。
_WEAK_TYPES = ("status", "size")


def _as_list(value) -> list:
    """标量包装成单元素列表（模板里 words/headers 写成单个字符串时
    此前会被逐字符迭代）；None/空串 -> []。"""
    if value is None or value == "":
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def header_matcher_has_values(m) -> bool:
    """header matcher 是否带值判据（带值才算内容校验，不算弱 matcher）。"""
    if m.get("values") or m.get("value") or m.get("words"):
        return True
    headers = m.get("headers")
    return isinstance(headers, dict) and any(headers.values())


def match_header(m, resp_headers) -> bool:
    """header matcher 判值（template_engine 与 poc_engine 共用）。

    支持写法：
      headers: ["X-Powered-By"]                    仅判存在
      headers: ["X-Powered-By"], values: ["PHP"]   存在且值含 PHP
      headers: {"X-Powered-By": "PHP"}             存在且值含 PHP
      header: "X-Powered-By", value: "PHP"         单数写法
      values: ["PHP"]                              任一头的值含 PHP
    此前只判头名存在、完全忽略 values：写了 values: [PHP] 的模板
    在任何带该头的站点（哪怕值是 ASP.NET）都会误报。头名大小写
    不敏感；值默认大小写敏感，case-insensitive: true 时不敏感；
    condition: and 时要求每个声明的头都命中（默认 or 任一命中）。
    无任何判据（没头名也没值）返回 False。
    """
    ci = bool(m.get("case-insensitive", False))
    cond = str(m.get("condition", "or")).lower()
    present = {}
    for k, v in (resp_headers or {}).items():
        present.setdefault(str(k).lower(), []).append(str(v))

    values = [str(v) for v in
              _as_list(m.get("values")) + _as_list(m.get("value"))
              + _as_list(m.get("words"))]

    def value_ok(actual_values, expected):
        for actual in actual_values:
            for exp in expected:
                if ci:
                    if exp.lower() in actual.lower():
                        return True
                elif exp in actual:
                    return True
        return False

    headers = m.get("headers")
    if isinstance(headers, dict):
        checks = []
        for name, expected in headers.items():
            actual = present.get(str(name).lower())
            if not actual:
                checks.append(False)
            elif expected in (None, ""):
                checks.append(True)
            else:
                checks.append(value_ok(actual, [str(expected)]))
        if not checks:
            return False
        return all(checks) if cond == "and" else any(checks)

    names = [str(n).lower() for n in
             _as_list(headers) + _as_list(m.get("header"))]
    if names:
        checks = []
        for name in names:
            actual = present.get(name)
            if not actual:
                checks.append(False)
            elif values:
                checks.append(value_ok(actual, values))
            else:
                checks.append(True)
        return all(checks) if cond == "and" else any(checks)
    if values:
        return value_ok([v for vs in present.values() for v in vs], values)
    return False


def _is_weak_matchers(matchers) -> bool:
    """一组 matcher 是否无法区分内容（在捕获式站点上必然全中）。"""
    for m in matchers:
        mtype = str(m.get("type", "status")).lower()
        if mtype == "header" and not header_matcher_has_values(m):
            continue
        if mtype in _WEAK_TYPES:
            continue
        return False        # 有 word/regex/dsl 等真实内容校验
    return True


def load_templates(dirs) -> list:
    """加载目录（可多个）下所有 .yaml/.yml/.json 模板，返回模板 dict 列表。"""
    if isinstance(dirs, str):
        dirs = [dirs]
    templates = []
    for d in dirs:
        if not d or not os.path.isdir(d):
            continue
        files = []
        for ext in ("*.yaml", "*.yml", "*.json"):
            files += glob.glob(os.path.join(d, "**", ext), recursive=True)
        for path in sorted(set(files)):
            for tpl in _load_file(path):
                if _valid(tpl):
                    tpl.setdefault("_file", os.path.basename(path))
                    templates.append(tpl)
    return templates


def _load_file(path) -> list:
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return []
    try:
        if path.endswith(".json"):
            data = json.loads(text)
        elif _HAS_YAML:
            data = list(yaml.safe_load_all(text))
            data = data[0] if len(data) == 1 else data
        else:
            return []
    except Exception:
        return []
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    return []


def _valid(tpl) -> bool:
    return isinstance(tpl, dict) and "requests" in tpl and "id" in tpl


def count_checks(templates) -> int:
    """统计模板贡献的检测点数量（每个 request 的每个 path 记一次）。"""
    n = 0
    for tpl in templates:
        for req in tpl.get("requests", []):
            paths = req.get("paths") or ([req.get("path")] if req.get("path") else [""])
            n += max(1, len(paths))
    return n


class TemplateRunner:
    """对单个目标执行一批模板。由 modules/nuclei.py 调用。"""

    def __init__(self, scanner, templates):
        self.s = scanner              # BaseScanner 实例（提供 get/post/add/url）
        self.templates = templates

    def run_template(self, tpl):
        info = tpl.get("info", {}) or {}
        sev = SEV_MAP.get(str(info.get("severity", "info")).lower(), "INFO")
        name = info.get("name", tpl.get("id"))
        category = info.get("category", "配置错误")
        hits = []

        for req in tpl.get("requests", []):
            method = str(req.get("method", "GET")).upper()
            paths = req.get("paths") or [req.get("path", "")]
            headers = req.get("headers") or None
            body = req.get("body")
            cond = str(req.get("matchers-condition", "or")).lower()
            matchers = req.get("matchers", []) or []

            for p in paths:
                url = self.s.url(p) if p else self.s.target
                if method == "POST":
                    r = self.s.post(url, data=body, headers=headers)
                elif headers:
                    r = self.s.get(url, headers=headers)
                else:
                    r = self.s.probe_get(url)   # 幂等 GET 走共享缓存，去重
                if r is None:
                    continue
                if self._eval(matchers, cond, r, url=url, path=p):
                    self.s.add(category, sev,
                               f"[模板:{tpl.get('id')}] {name}",
                               evidence=f"{method} {url} -> {r.status_code}",
                               url=url,
                               confidence="疑似" if sev in ("INFO", "LOW") else "确认")
                    hits.append(tpl.get("id"))
                    break   # 该模板命中一次即可
        return hits

    def _eval(self, matchers, cond, resp, url=None, path=None) -> bool:
        if not matchers:
            return False
        # 捕获式站点（任意路径都返回同一个 200 页）上，只判状态码/长度/头是否存在
        # 的模板会全部命中 —— 与软 404 样本一致时直接判为不命中。
        if self._soft404(resp) and _is_weak_matchers(matchers):
            self.weak_skipped = getattr(self, "weak_skipped", 0) + 1
            return False
        results = [self._match(m, resp, url=url, path=path) for m in matchers]
        return all(results) if cond == "and" else any(results)

    def _soft404(self, resp):
        try:
            return bool(self.s.is_soft404(resp))
        except Exception:
            return False

    # 本引擎真实实现的 matcher 类型；未知类型一律不命中
    _KNOWN_TYPES = frozenset({"status", "size", "word", "regex", "header"})

    def _match(self, m, resp, url=None, path=None) -> bool:
        mtype = str(m.get("type") or "").strip().lower()
        if mtype not in self._KNOWN_TYPES:
            # 未知类型此前 ok=False、再被 negative 翻成 True，
            # 等于「写错的 matcher 恒命中」。未知/缺失类型直接不命中，
            # negative 也不翻转。
            return False
        part = str(m.get("part", "body")).lower()
        neg = bool(m.get("negative", False))
        body = resp.text or ""
        header_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        hay = {"body": body, "header": header_blob,
               "all": body + "\n" + header_blob}.get(part, body)
        # 去掉「请求自身的 URL/路径」：很多站点会把路径回显到页面里，
        # 会让 words: ["swagger"] 这类模板只因 /swagger.json 回显而命中。
        for echo in (url, path):
            if echo and len(echo) > 3:
                hay = hay.replace(echo, " ")
                hay = hay.replace(echo.lstrip("/"), " ")
        ci = bool(m.get("case-insensitive", False))
        cond = str(m.get("condition", "or")).lower()

        if mtype == "status":
            wanted = []
            for code in _as_list(m.get("status")):
                try:
                    wanted.append(int(code))
                except (TypeError, ValueError):
                    continue
            if not wanted:
                return False
            ok = resp.status_code in wanted
        elif mtype == "size":
            wanted = []
            for size in _as_list(m.get("size")):
                try:
                    wanted.append(int(size))
                except (TypeError, ValueError):
                    continue
            if not wanted:
                return False
            content = getattr(resp, "content", None)
            length = len(content) if content is not None else len(body.encode())
            ok = length in wanted
        elif mtype == "word":
            words = [str(w) for w in _as_list(m.get("words"))]
            if not words:
                return False        # 空判据 + condition:and 此前 all([])=True
            h = hay.lower() if ci else hay
            checks = [(w.lower() if ci else w) in h for w in words]
            ok = all(checks) if cond == "and" else any(checks)
        elif mtype == "regex":
            pats = [str(p) for p in _as_list(m.get("regex"))]
            if not pats:
                return False
            flags = re.I if ci else 0
            checks = []
            for pat in pats:
                try:
                    checks.append(bool(re.search(pat, hay, flags)))
                except re.error:
                    checks.append(False)
            ok = all(checks) if cond == "and" else any(checks)
        else:  # header：判存在 + 判值（见 match_header）
            if not (_as_list(m.get("headers")) or _as_list(m.get("header"))
                    or m.get("values") or m.get("value") or m.get("words")):
                return False
            ok = match_header(m, resp.headers)
        return (not ok) if neg else ok
