"""
PoC 验证引擎（nuclei 兼容子集）v12.0
Author: 火柴 | GitHub: huocai250

在 v11 的「请求 + 匹配」模板引擎之上，扩展为可执行自动化 PoC 验证的引擎：
  - 兼容 nuclei `http:` 模板语法（method/path/raw/headers/body/matchers/extractors）
  - 支持多请求串联、变量/helper（{{BaseURL}}、{{randstr}}、{{base64()}} 等）
  - 支持 extractor 提取变量并在后续请求中引用（internal）
  - 支持 payloads 模糊测试（batteringram / pitchfork / clusterbomb）
  - 支持 DSL 匹配器（contains/len/regex/to_lower 等安全求值，不执行任意代码）
  - 支持 req-condition、stop-at-first-match、cookie 复用、redirects 控制
  - OOB 探测：{{interactsh-url}} 映射到 --canary 指定域名（需自建 collaborator 观测）

安全边界：PoC 模板只做「漏洞验证」，默认载荷为无害标记/回显类；本引擎不执行
模板中的任何代码（DSL 仅做白名单式求值）。请仅对已获书面授权的目标使用。
"""
import base64
import hashlib
import json
import os
import random
import re
import string
import time
from collections import Counter
from urllib.parse import quote, unquote, urlparse

from core.template_engine import header_matcher_has_values, match_header

SEV_MAP = {
    "info": "INFO", "low": "LOW", "medium": "MEDIUM",
    "high": "HIGH", "critical": "CRITICAL",
}

# ---------------- 动态 helper ----------------


def _randstr(n=8):
    try:
        n = int(n)
    except (TypeError, ValueError):
        n = 8
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(max(1, n)))


def _randint(a=0, b=9999):
    try:
        return random.randint(int(a), int(b))
    except (TypeError, ValueError):
        return random.randint(0, 9999)


def _b64(s):
    return base64.b64encode(str(s).encode()).decode()


def _b64d(s):
    try:
        return base64.b64decode(str(s)).decode(errors="ignore")
    except Exception:
        return ""


def _urlenc(s):
    return quote(str(s), safe="")


def _urlenc_all(s):
    return quote(str(s), safe="")


def _urldec(s):
    return unquote(str(s))


def _md5(s):
    return hashlib.md5(str(s).encode()).hexdigest()


def _sha1(s):
    return hashlib.sha1(str(s).encode()).hexdigest()


def _sha256(s):
    return hashlib.sha256(str(s).encode()).hexdigest()


def _hexdec(s):
    try:
        return bytes.fromhex(str(s)).decode(errors="ignore")
    except Exception:
        return str(s)


def _hexenc(s):
    return str(s).encode().hex()


def _tolower(s):
    return str(s).lower()


def _toupper(s):
    return str(s).upper()


def _trim(s):
    return str(s).strip()


HELPERS = {
    "randstr": _randstr, "rand_int": _randint, "randint": _randint,
    "base64": _b64, "base64_decode": _b64d, "url_encode": _urlenc,
    "url_decode": _urldec, "md5": _md5, "sha1": _sha1, "sha256": _sha256,
    "hex_decode": _hexdec, "hex_encode": _hexenc, "to_lower": _tolower,
    "to_upper": _toupper, "trim": _trim,
}

# {{name}} / {{name(args)}} 两种形态
_HELPER_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*\}\}")


def _resolve_helpers(text, variables):
    """把字符串中的 {{var}} / {{func(args)}} 全部替换。"""
    if not isinstance(text, str) or "{{" not in text:
        return text

    def repl(m):
        name, args = m.group(1), (m.group(2) or "").strip()
        if name in variables:
            val = variables[name]
            return str(val) if val is not None else ""
        fn = HELPERS.get(name)
        if fn is not None:
            # 参数支持嵌套 {{}}，先解析一层
            if args:
                parsed = [a.strip().strip("'\"") for a in _split_args(args)]
                try:
                    return str(fn(*parsed))
                except Exception:
                    return ""
            try:
                return str(fn())
            except Exception:
                return ""
        return m.group(0)

    for _ in range(3):          # 多轮展开，处理嵌套
        if "{{" not in text:
            break
        new = _HELPER_RE.sub(repl, text)
        if new == text:
            break
        text = new
    return text


def _split_args(args):
    """按逗号切分函数参数（忽略括号内逗号，支持字符串引号）。"""
    parts, cur, depth, quote_ch = [], "", 0, None
    for ch in args:
        if quote_ch:
            cur += ch
            if ch == quote_ch:
                quote_ch = None
            continue
        if ch in ("'", '"'):
            quote_ch, cur = ch, cur + ch
        elif ch == "(":
            depth, cur = depth + 1, cur + ch
        elif ch == ")":
            depth, cur = depth - 1, cur + ch
        elif ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    return parts


# ---------------- DSL 匹配器（白名单求值） ----------------

_TOKEN_RE = re.compile(
    r"\s*(?:(?P<num>\d+(?:\.\d+)?)|(?P<str>'(?:\\.|[^'])*'|\"(?:\\.|[^\"])*\")|"
    r"(?P<op>==|!=|<=|>=|=~|!~|&&|\|\||[<>()!,])|(?P<ident>[A-Za-z_][A-Za-z0-9_.]*))\s*",
    re.S,
)


class _DSLError(Exception):
    pass


def _tokenize(expr):
    toks, pos = [], 0
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            raise _DSLError(f"无法解析: {expr[pos:pos+40]!r}")
        if m.group("num"):
            toks.append(("num", float(m.group("num"))))
        elif m.group("str"):
            s = m.group("str")[1:-1].replace("\\'", "'").replace('\\"', '"').replace("\\\\", "\\")
            toks.append(("str", s))
        elif m.group("op"):
            toks.append(("op", m.group("op")))
        elif m.group("ident"):
            toks.append(("ident", m.group("ident")))
        pos = m.end()
    toks.append(("eof", ""))
    return toks


class _DSL:
    """递归下降求值器：只支持白名单函数与字段，杜绝任意代码执行。"""

    FUNCS = {
        "contains": lambda a, b: str(b) in str(a),
        "contains_all": lambda a, b: all(str(x) in str(a) for x in _as_list(b)),
        "contains_any": lambda a, b: any(str(x) in str(a) for x in _as_list(b)),
        "starts_with": lambda a, b: str(a).startswith(str(b)),
        "ends_with": lambda a, b: str(a).endswith(str(b)),
        "len": lambda a: len(a),
        "regex": lambda a, b: bool(re.search(str(b), str(a))),
        "to_lower": _tolower,
        "to_upper": _toupper,
        "to_string": lambda a: str(a),
        "int": lambda a: int(float(a)),
        "concat": lambda *a: "".join(str(x) for x in a),
        "join": lambda a, sep=",": str(sep).join(str(x) for x in _as_list(a)),
        "trim": _trim,
        "substr": lambda a, s, e=None: str(a)[int(s):(int(e) if e is not None else None)],
        "replace": lambda a, o, n: str(a).replace(str(o), str(n)),
        "split": lambda a, sep: str(a).split(str(sep)),
        "hex_decode": _hexdec,
        "base64_decode": _b64d,
    }

    def __init__(self, fields):
        self.fields = fields

    def eval(self, expr):
        self.toks = _tokenize(expr)
        self.pos = 0
        v = self._or()
        if self._peek()[0] != "eof":
            raise _DSLError(f"多余 token: {self._peek()}")
        return v

    def _peek(self):
        return self.toks[self.pos]

    def _next(self):
        t = self.toks[self.pos]
        self.pos += 1
        return t

    def _or(self):
        v = self._and()
        while self._peek()[0] == "op" and self._peek()[1] in ("||", "or"):
            self._next()
            r = self._and()
            v = bool(v) or bool(r)
        return v

    def _and(self):
        v = self._cmp()
        while self._peek()[0] == "op" and self._peek()[1] in ("&&", "and"):
            self._next()
            r = self._cmp()
            v = bool(v) and bool(r)
        return v

    def _cmp(self):
        v = self._unary()
        t = self._peek()
        if t[0] == "op" and t[1] in ("==", "!=", "<", "<=", ">", ">=", "=~", "!~"):
            self._next()
            r = self._unary()
            op = t[1]
            if op == "==":
                return v == r
            if op == "!=":
                return v != r
            if op == "<":
                return v < r
            if op == "<=":
                return v <= r
            if op == ">":
                return v > r
            if op == ">=":
                return v >= r
            if op == "=~":
                return bool(re.search(str(r), str(v)))
            if op == "!~":
                return not re.search(str(r), str(v))
        return v

    def _unary(self):
        t = self._peek()
        if t[0] == "op" and t[1] == "!":
            self._next()
            return not bool(self._unary())
        if t[0] == "ident" and t[1] == "not":
            self._next()
            return not bool(self._unary())
        return self._primary()

    def _primary(self):
        t = self._next()
        if t[0] == "num" or t[0] == "str":
            return t[1]
        if t[0] == "ident":
            name = t[1]
            if name in ("true", "True"):
                return True
            if name in ("false", "False"):
                return False
            if name in ("null", "nil", "None"):
                return None
            if self._peek()[0] == "op" and self._peek()[1] == "(":
                self._next()
                args = []
                if not (self._peek()[0] == "op" and self._peek()[1] == ")"):
                    while True:
                        args.append(self._or())
                        p = self._next()
                        if p[0] == "op" and p[1] == ")":
                            break
                        if not (p[0] == "op" and p[1] == ","):
                            raise _DSLError(f"期望逗号: {p}")
                fn = self.FUNCS.get(name)
                if fn is None:
                    raise _DSLError(f"未知函数: {name}")
                try:
                    return fn(*args)
                except Exception:
                    return None
            return self.fields.get(name)
        if t[0] == "op" and t[1] == "(":
            v = self._or()
            p = self._next()
            if not (p[0] == "op" and p[1] == ")"):
                raise _DSLError("缺少右括号")
            return v
        raise _DSLError(f"意外 token: {t}")


def _as_list(x):
    if isinstance(x, (list, tuple)):
        return list(x)
    return [x]


def dsl_match(expr, fields):
    """安全求值 DSL 表达式；失败返回 False（不中断扫描）。"""
    try:
        return bool(_DSL(fields).eval(expr))
    except Exception:
        return False


# _dsl_fields 真实提供的字段（带 _N 下标的历史字段另算）
KNOWN_DSL_FIELDS = frozenset({
    "status_code", "body", "header", "all_headers", "content_length",
    "duration", "response_time", "raw", "response", "request",
})
_INDEXED_DSL_FIELD_RE = re.compile(
    r"^(body|header|all_headers|status_code|content_length|duration|"
    r"response_time)_\d+$")
_DSL_KEYWORDS = frozenset({"true", "false", "null", "nil", "none",
                           "and", "or", "not"})


def _template_dsl_exprs(tpl):
    """模板内全部 DSL 表达式（matcher + extractor）。"""
    exprs = []
    for req in tpl.get("http") or tpl.get("requests") or []:
        if not isinstance(req, dict):
            continue
        for section in ("matchers", "extractors"):
            for item in req.get(section) or []:
                if not isinstance(item, dict):
                    continue
                if str(item.get("type", "")).lower() != "dsl":
                    continue
                raw = item.get("dsl") or []
                exprs += [str(e) for e in
                          (raw if isinstance(raw, list) else [raw])]
    return exprs


def _template_dsl_variables(tpl):
    """模板自带变量名（variables/payloads/extractor internal 名），
    DSL 里引用它们不算未知字段。"""
    names = set()

    def _add_mapping(mapping):
        if isinstance(mapping, dict):
            names.update(str(k) for k in mapping)
        elif isinstance(mapping, list):
            for item in mapping:
                if isinstance(item, dict):
                    names.update(str(k) for k in item)

    _add_mapping(tpl.get("variables"))
    for req in tpl.get("http") or tpl.get("requests") or []:
        if not isinstance(req, dict):
            continue
        _add_mapping(req.get("variables"))
        _add_mapping(req.get("payloads"))
        for ex in req.get("extractors") or []:
            if isinstance(ex, dict) and ex.get("name"):
                names.add(str(ex["name"]))
    return names


def dsl_unknown_field_stats(templates) -> dict:
    """统计模板 DSL 用到的不支持字段/函数。

    返回 {"fields": {字段: 用到它的模板数}, "functions": {...},
    "templates_affected": n, "templates_total": n}。未知字段在
    求值时恒为 None，相关 matcher 实际永远不命中——加载期
    把这个覆盖缺口数出来告警，而不是静默当「没漏洞」。
    """
    field_templates, func_templates = Counter(), Counter()
    affected = 0
    templates = [t for t in (templates or []) if isinstance(t, dict)]
    for tpl in templates:
        exprs = _template_dsl_exprs(tpl)
        if not exprs:
            continue
        known = KNOWN_DSL_FIELDS | _template_dsl_variables(tpl)
        unknown_fields, unknown_funcs = set(), set()
        for expr in exprs:
            try:
                toks = _tokenize(expr)
            except Exception:               # noqa: BLE001
                continue
            for i, (kind, value) in enumerate(toks):
                if kind != "ident":
                    continue
                name = value.split(".")[0]
                nxt = toks[i + 1] if i + 1 < len(toks) else ("eof", "")
                if nxt == ("op", "("):
                    if name not in _DSL.FUNCS:
                        unknown_funcs.add(name)
                elif name.lower() in _DSL_KEYWORDS:
                    continue
                elif name not in known \
                        and not _INDEXED_DSL_FIELD_RE.match(name):
                    unknown_fields.add(name)
        if unknown_fields or unknown_funcs:
            affected += 1
            field_templates.update(unknown_fields)
            func_templates.update(unknown_funcs)
    return {"fields": dict(field_templates),
            "functions": dict(func_templates),
            "templates_affected": affected,
            "templates_total": len(templates)}


_DSL_WARNED_SIGNATURES = set()


def warn_unknown_dsl_fields(templates, source: str = "加载") -> dict:
    """加载期计数告警：同一批统计签名只 log WARN 一次。"""
    stats = dsl_unknown_field_stats(templates)
    if not stats["templates_affected"]:
        return stats
    signature = (tuple(sorted(stats["fields"].items())),
                 tuple(sorted(stats["functions"].items())),
                 stats["templates_affected"])
    if signature in _DSL_WARNED_SIGNATURES:
        return stats
    _DSL_WARNED_SIGNATURES.add(signature)
    try:
        from core.colors import log
        top_fields = "、".join(
            f"{k}×{v}" for k, v in
            Counter(stats["fields"]).most_common(10))
        top_funcs = "、".join(
            f"{k}()×{v}" for k, v in
            Counter(stats["functions"]).most_common(10))
        detail = "；".join(x for x in (
            f"未知字段 {top_fields}" if top_fields else "",
            f"未知函数 {top_funcs}" if top_funcs else "") if x)
        log("WARN", f"PoC DSL 覆盖缺口（{source}）："
                    f"{stats['templates_affected']}/"
                    f"{stats['templates_total']} 个模板用到不支持的"
                    f" DSL 字段/函数，相关 matcher 恒不命中。{detail}")
    except Exception:                       # noqa: BLE001
        pass
    return stats


# ---------------- 加载 ----------------

def _load_yaml(path):
    try:
        import yaml
        with open(path, encoding="utf-8", errors="ignore") as f:
            data = list(yaml.safe_load_all(f))
        docs = []
        for d in data:
            if isinstance(d, dict):
                docs.append(d)
            elif isinstance(d, list):
                docs += [x for x in d if isinstance(x, dict)]
        return docs
    except Exception:
        return []


def load_poc_dirs(dirs, index_file=None, use_index=True):
    """加载 PoC 模板。优先使用预构建 index.json（快速），再增量加载
    pocs/custom 与用户 --pocs 目录（YAML 实时解析）。"""
    templates = []
    seen = set()
    if use_index and index_file and os.path.isfile(index_file):
        try:
            with open(index_file, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get("parts"):
                # 分片索引：清单 + index/part-*.json
                base = os.path.dirname(os.path.abspath(index_file))
                merged = []
                for part in data["parts"]:
                    with open(os.path.join(base, part),
                              encoding="utf-8") as pf:
                        merged.extend(json.load(pf))
                data = merged
            elif isinstance(data, dict):
                data = data.get("templates", [])
            for tpl in data:
                if isinstance(tpl, dict) and tpl.get("id"):
                    tpl.setdefault("_source", "index")
                    templates.append(tpl)
                    seen.add(tpl["id"])
        except Exception:
            templates = []
            seen = set()
    for d in dirs or []:
        if not d or not os.path.isdir(d):
            continue
        files = []
        for ext in ("*.yaml", "*.yml"):
            files += glob_join(d, ext)
        for path in sorted(files):
            for tpl in _load_yaml(path):
                if not isinstance(tpl, dict) or not tpl.get("id"):
                    continue
                if tpl["id"] in seen:
                    continue
                tpl["_source"] = os.path.relpath(path, d) if os.path.isabs(path) else path
                templates.append(tpl)
                seen.add(tpl["id"])
    # 加载期覆盖标注：未知 DSL 字段/函数计数告警（只 WARN 一次）
    warn_unknown_dsl_fields(templates, source="模板加载")
    return templates


def glob_join(d, ext):
    import glob
    return glob.glob(os.path.join(d, "**", ext), recursive=True)


SUPPORTED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

# 只判断「请求成功」而不看内容的 matcher：status/size，以及只声明 headers 名单
# （仅判存在）的 header matcher。这类组合在捕获式站点上必然全中。
_WEAK_MATCHER_TYPES = ("status", "size")


def _weak_matchers(matchers) -> bool:
    for m in matchers:
        mtype = str(m.get("type", "status")).lower()
        if mtype == "header" and not header_matcher_has_values(m):
            continue
        if mtype in _WEAK_MATCHER_TYPES:
            continue
        return False
    return True

# 本引擎不实现的 nuclei 协议/特性：命中即视为「无法真实执行」
UNSUPPORTED_PROTOCOLS = ("code", "javascript", "tcp", "udp", "dns", "websocket",
                         "headless", "ssl", "file", "whois")


def template_supported(tpl) -> bool:
    """判断模板是否能被本引擎真实执行（方法/协议/特性支持矩阵）。

    用于在「库里有 8600 个模板」和「实际能跑多少」之间给出诚实的数字，
    避免把 code/javascript/race 类模板当成有效覆盖。
    """
    if not isinstance(tpl, dict):
        return False
    for key in UNSUPPORTED_PROTOCOLS:
        if tpl.get(key):
            return False
    reqs = tpl.get("http") or tpl.get("requests") or []
    if not isinstance(reqs, list) or not reqs:
        return False
    for req in reqs:
        if not isinstance(req, dict):
            return False
        if req.get("race") or req.get("race_count") or req.get("fuzzing"):
            return False
        methods = req.get("method")
        if methods is None:
            continue
        seq = methods if isinstance(methods, (list, tuple)) else [methods]
        for m in seq:
            if str(m).upper() not in SUPPORTED_METHODS:
                return False
    return True


def poc_stats(templates):
    """统计模板库：总数 / 各严重级 / 可运行 HTTP 模板数 / 本引擎可真实执行数。"""
    total = len(templates)
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    runnable = 0
    supported = 0
    for t in templates:
        s = str((t.get("info") or {}).get("severity", "info")).lower()
        sev[s] = sev.get(s, 0) + 1
        reqs = t.get("http") or t.get("requests") or []
        if any(isinstance(r, dict) and (r.get("method") or r.get("path") or r.get("paths") or r.get("raw")) for r in reqs):
            runnable += 1
        if template_supported(t):
            supported += 1
    return {"total": total, "runnable": runnable, "supported": supported,
            "severity": sev}


# ---------------- PoC 运行器 ----------------

class PocRunner:
    """对单个目标执行 PoC 模板。"""

    MAX_PAYLOAD_COMBOS = 500   # 单模板模糊测试组合上限，防止组合爆炸

    def __init__(self, scanner, templates, canary=None):
        self.s = scanner
        self.templates = templates
        self.canary = canary
        # 直构造（未经 load_poc_dirs）时也做一次未知 DSL 字段告警；
        # 与加载期同一签名只 WARN 一次（见 warn_unknown_dsl_fields）
        self.dsl_unknown_stats = warn_unknown_dsl_fields(
            templates, source="PoC 运行器")

    # ---- 基础变量 ----
    def _base_vars(self, tpl, req_index=0):
        target = self.s.target.rstrip("/")
        p = urlparse(target)
        root = f"{p.scheme}://{p.netloc}"
        host = p.hostname or ""
        port = p.port
        host_header = p.netloc if not (port and ((p.scheme == "http" and port == 80) or (p.scheme == "https" and port == 443))) else f"{host}:{port}"
        token = _randstr(6)
        canary = self.canary or "oob.canary.example"
        vars_ = {
            "baseURL": target,
            "BaseURL": target,
            "root_url": root,
            "RootURL": root,
            "Hostname": host_header,
            "hostname": host,
            "Host": host_header,
            "path": p.path or "/",
            "interactsh-url": f"{token}.{canary}",
            "interactsh_protocol": "http",
            "randstr": _randstr(),
            "rand_int": _randint(),
        }
        # 模板级 variables
        tv = tpl.get("variables") or {}
        if isinstance(tv, list):
            for item in tv:
                if isinstance(item, dict):
                    for k, v in item.items():
                        vars_[k] = _resolve_helpers(str(v), vars_)
        elif isinstance(tv, dict):
            for k, v in tv.items():
                vars_[k] = _resolve_helpers(str(v), vars_)
        # 请求级 variables
        return vars_

    def _vars_with(self, tpl, req, base, payload=None, extracted=None):
        vars_ = dict(base)
        if extracted:
            vars_.update(extracted)
        rv = req.get("variables") or {}
        if isinstance(rv, list):
            for item in rv:
                if isinstance(item, dict):
                    for k, v in item.items():
                        vars_[k] = _resolve_helpers(str(v), vars_)
        elif isinstance(rv, dict):
            for k, v in rv.items():
                vars_[k] = _resolve_helpers(str(v), vars_)
        if payload:
            vars_.update(payload)
            vars_["payload"] = next(iter(payload.values()), "")
        return vars_

    # ---- 请求构造 ----
    def _build_request(self, req, vars_):
        method = str(req.get("method", "GET")).upper()
        headers = dict(req.get("headers") or {})
        body = req.get("body")
        raw_path = req.get("paths") or req.get("path") or [""]
        if isinstance(raw_path, str):
            raw_path = [raw_path]
        paths = raw_path
        raw = req.get("raw")

        if raw:
            raws = raw if isinstance(raw, list) else [raw]
            out = []
            for r0 in raws:
                if isinstance(r0, str) and r0.strip():
                    out += self._from_raw(_resolve_helpers(r0, vars_), vars_)
            return out

        out = []
        for p in paths:
            p = _resolve_helpers(str(p or ""), vars_)
            if p.startswith(("http://", "https://")):
                url = p
            elif p.startswith("/"):
                url = self.s.url(p.lstrip("/"))
            else:
                url = self.s.url(p)
            hdrs = {_resolve_helpers(str(k), vars_): _resolve_helpers(str(v), vars_)
                    for k, v in headers.items()}
            b = _resolve_helpers(body, vars_) if isinstance(body, str) else body
            out.append((method, url, hdrs, b))
        return out

    def _from_raw(self, raw_text, vars_):
        lines = raw_text.replace("\r\n", "\n").split("\n")
        first = lines[0].strip()
        parts = first.split()
        method = parts[0].upper() if parts else "GET"
        target = parts[1] if len(parts) > 1 else "/"
        headers, body_lines, in_body = {}, [], False
        for ln in lines[1:]:
            if in_body:
                body_lines.append(ln)
                continue
            if ln.strip() == "":
                in_body = True
                continue
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip()] = v.strip()
        body = "\n".join(body_lines)
        if target.startswith(("http://", "https://")):
            url = target
        elif target.startswith("/"):
            url = self.s.url(target.lstrip("/"))
        else:
            url = self.s.url(target)
        return [(method, url, headers, body)]

    # ---- 提取器 ----
    def _extract(self, req, resp, vars_):
        out = {}
        for ex in req.get("extractors") or []:
            if not isinstance(ex, dict):
                continue
            etype = ex.get("type")
            part = ex.get("part", "body")
            hay = self._part_text(resp, part)
            vals = []
            if etype == "regex":
                group = int(ex.get("group", 0))
                for pat in ex.get("regex") or []:
                    try:
                        m = re.search(pat, hay)
                        if m and m.lastindex is not None and group <= m.lastindex:
                            vals.append(m.group(group))
                        elif m:
                            vals.append(m.group(0))
                    except re.error:
                        pass
            elif etype == "word":
                for w in ex.get("words") or []:
                    if w in hay:
                        vals.append(w)
            elif etype == "kval":
                for k in ex.get("kval") or []:
                    v = resp.headers.get(k)
                    if v is not None:
                        vals.append(v)
            elif etype == "json":
                import json as _json
                try:
                    data = _json.loads(resp.text or "{}")
                    for path in ex.get("json") or []:
                        v = _json_get(data, path)
                        if v is not None:
                            vals.append(str(v))
                except Exception:
                    pass
            if not vals:
                continue
            name = ex.get("name") or ""
            if ex.get("internal") and name:
                out[name] = vals[0]
        return out

    def _part_text(self, resp, part, state=None):
        """取匹配文本。

        v14.1：支持 `body_1` / `header_2` / `raw_3` 这类下标写法，
        这样 `req-condition: true` 的模板可以回溯任意前序响应，
        而不只是最后一条。
        """
        part = (part or "body").lower()
        m = re.match(r"^(body|header|all_headers|raw|response|all)_(\d+)$", part)
        if m and state:
            base, idx = m.group(1), int(m.group(2))
            prev = (state.get("responses") or [])
            if 0 < idx <= len(prev):
                return self._part_text(prev[idx - 1], base, None)
        body = resp.text or ""
        header_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        raw_resp = f"HTTP/1.1 {resp.status_code}\n{header_blob}\n\n{body}"
        if part in ("header", "all_headers"):
            return header_blob
        if part == "raw" or part == "response":
            return raw_resp
        if part == "all":
            return header_blob + "\n" + body
        return body

    def _part_bytes(self, resp, part, state=None):
        """_part_text 的字节版，供 binary matcher 在原始响应字节上匹配
        （SQLite/ZIP 等文件头含 \\x00，文本解码会破坏）。"""
        part = (part or "body").lower()
        m = re.match(r"^(body|header|all_headers|raw|response|all)_(\d+)$", part)
        if m and state:
            base, idx = m.group(1), int(m.group(2))
            prev = (state.get("responses") or [])
            if 0 < idx <= len(prev):
                return self._part_bytes(prev[idx - 1], base, None)
        content = resp.content or b""
        header_blob = "\n".join(
            f"{k}: {v}" for k, v in resp.headers.items()).encode("utf-8", "ignore")
        if part in ("header", "all_headers"):
            return header_blob
        if part in ("raw", "response", "all"):
            return header_blob + b"\n\n" + content
        return content

    # ---- 匹配器 ----
    def _match(self, req, resp, state, req_index):
        matchers = req.get("matchers") or []
        if not matchers:
            return False
        # 捕获式站点（任何路径都返回同一个 200 页面）上，"仅状态码/长度/头存在"
        # 的 matcher 会 100% 假阳性。结果与软 404 样本一致时直接判为不命中。
        if getattr(resp, "_wvs_soft404", False) and _weak_matchers(matchers):
            self.weak_skipped = getattr(self, "weak_skipped", 0) + 1
            return False
        cond = str(req.get("matchers-condition", "or")).lower()
        results = [self._match_one(m, resp, state, req_index) for m in matchers]
        return all(results) if cond == "and" else any(results)

    # 本引擎真实实现的 matcher 类型；未知类型一律不命中
    _KNOWN_MATCHER_TYPES = frozenset(
        {"status", "size", "word", "regex", "binary", "header", "dsl"})

    def _match_one(self, m, resp, state, req_index):
        mtype = str(m.get("type") or "").strip().lower()
        if mtype not in self._KNOWN_MATCHER_TYPES:
            # 未知类型此前 ok=False、再被 negative 翻成 True 恒命中
            return False
        neg = bool(m.get("negative", False))
        ci = bool(m.get("case-insensitive", False))
        part = m.get("part", "body")
        cond = str(m.get("condition", "or")).lower()

        def _list(value):
            if value is None or value == "":
                return []
            return list(value) if isinstance(value, (list, tuple)) else [value]

        if mtype == "status":
            wanted = []
            for code in _list(m.get("status")):
                try:
                    wanted.append(int(code))
                except (TypeError, ValueError):
                    continue
            if not wanted:
                return False
            ok = resp.status_code in wanted
        elif mtype == "size":
            wanted = []
            for size in _list(m.get("size")):
                try:
                    wanted.append(int(size))
                except (TypeError, ValueError):
                    continue
            if not wanted:
                return False
            ok = len(resp.content or b"") in wanted
        elif mtype == "word":
            words = [str(w) for w in _list(m.get("words"))]
            if not words:
                return False        # 空判据 + and 此前 all([])=True
            hay = self._part_text(resp, part, state)
            if ci:
                hay = hay.lower()
                words = [w.lower() for w in words]
            checks = [w in hay for w in words]
            ok = all(checks) if cond == "and" else any(checks)
        elif mtype == "regex":
            pats = [str(p) for p in _list(m.get("regex"))]
            if not pats:
                return False
            hay = self._part_text(resp, part, state)
            flags = re.I if ci else 0
            checks = []
            for pat in pats:
                try:
                    checks.append(bool(re.search(pat, hay, flags)))
                except re.error:
                    checks.append(False)
            ok = all(checks) if cond == "and" else any(checks)
        elif mtype == "binary":
            # nuclei binary matcher：hex 编码的字节串（如 SQLite 头
            # 53514C69746520666F726D6174203300）在响应原始字节中出现
            hexes = _list(m.get("binary"))
            if not hexes:
                return False
            hay = self._part_bytes(resp, part, state)
            checks = []
            for h in hexes:
                try:
                    needle = bytes.fromhex(str(h).replace(" ", ""))
                except ValueError:
                    checks.append(False)
                    continue
                checks.append(bool(needle) and needle in hay)
            ok = all(checks) if cond == "and" else any(checks)
        elif mtype == "header":
            # 判存在 + 判值（与 template_engine 共用，见 match_header）
            if not (_list(m.get("headers")) or _list(m.get("header"))
                    or m.get("values") or m.get("value") or m.get("words")):
                return False
            ok = match_header(m, resp.headers)
        else:  # dsl
            exprs = _list(m.get("dsl"))
            if not exprs:
                return False
            checks = [dsl_match(e, self._dsl_fields(resp, state, req_index))
                      for e in exprs]
            ok = all(checks) if cond == "and" else any(checks)
        return (not ok) if neg else ok

    def _dsl_fields(self, resp, state, req_index):
        body = resp.text or ""
        header_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        raw_resp = f"HTTP/1.1 {resp.status_code}\n{header_blob}\n\n{body}"
        # 真实耗时（秒，float）：_do_request 记录在 resp/state 上；
        # 都没有时 0（未经本引擎发出的响应，如单测替身）。
        durations = state.get("durations") or []
        duration = getattr(resp, "_wvs_duration", None)
        if duration is None:
            duration = getattr(resp, "_wvs_elapsed", None)
        if duration is None and durations:
            duration = durations[-1]
        duration = float(duration or 0)
        fields = {
            "status_code": resp.status_code,
            "body": body,
            "header": header_blob,
            "all_headers": header_blob,
            "content_length": len(resp.content or b""),
            "duration": duration,
            "response_time": duration,
            "raw": raw_resp,
            "response": raw_resp,
            "request": "",
        }
        fields.update(state.get("extracted") or {})
        fields.update(state.get("payload") or {})
        # req-condition: 提供 body_1/status_code_1 等历史字段
        for i, prev in enumerate(state.get("responses") or [], 1):
            pb = prev.text or ""
            ph = "\n".join(f"{k}: {v}" for k, v in prev.headers.items())
            fields[f"body_{i}"] = pb
            fields[f"header_{i}"] = ph
            fields[f"all_headers_{i}"] = ph
            fields[f"status_code_{i}"] = prev.status_code
            fields[f"content_length_{i}"] = len(prev.content or b"")
            prev_duration = getattr(prev, "_wvs_duration", None)
            if prev_duration is None and i <= len(durations):
                prev_duration = durations[i - 1]
            fields[f"duration_{i}"] = float(prev_duration or 0)
            fields[f"response_time_{i}"] = float(prev_duration or 0)
        return fields

    def _capped(self, n: int) -> int:
        cap = self._combo_cap()
        return min(n, cap) if cap else n

    def _combo_cap(self) -> int:
        """单模板 payload 组合上限。

        默认 500（防止 clusterbomb 组合爆炸），配置 `--max-combos 0`
        时返回 0，表示不设上限。
        """
        cfg = getattr(self.s, "config", None)
        cap = getattr(cfg, "max_combos", self.MAX_PAYLOAD_COMBOS)
        try:
            cap = int(cap)
        except (TypeError, ValueError):
            cap = self.MAX_PAYLOAD_COMBOS
        return cap if cap > 0 else 0

    # ---- payload 组合 ----
    def _payload_combos(self, req):
        payloads = req.get("payloads") or {}
        if not isinstance(payloads, dict):
            return [None]
        cleaned = {}
        for k, v in payloads.items():
            if isinstance(v, str) and not v.startswith("{{"):
                # 可能是文件路径（wordlist），跳过无法读取的
                if os.path.isfile(v):
                    try:
                        with open(v, encoding="utf-8", errors="ignore") as f:
                            vals = [ln.strip() for ln in f if ln.strip()]
                    except OSError:
                        vals = []
                else:
                    vals = []
            elif isinstance(v, (list, tuple)):
                vals = [str(x) for x in v]
            else:
                vals = [str(v)]
            if vals:
                cleaned[k] = vals
        if not cleaned:
            return [None]
        attack = str(req.get("attack", "batteringram")).lower()
        names = list(cleaned.keys())
        if attack == "pitchfork":
            n = max(len(cleaned[k]) for k in names)
            n = self._capped(n)
            combos = []
            for i in range(n):
                combos.append({k: cleaned[k][i % len(cleaned[k])] for k in names})
            return combos
        if attack == "clusterbomb":
            import itertools
            prod = itertools.product(*[cleaned[k] for k in names])
            combos = []
            for vals in prod:
                combos.append(dict(zip(names, vals)))
                if self._combo_cap() and len(combos) >= self._combo_cap():
                    break
            return combos
        # batteringram：各变量独立迭代（每次只替换一个变量集合 -> 简化：同步推进）
        n = max(len(cleaned[k]) for k in names)
        n = self._capped(n)
        return [{k: cleaned[k][i % len(cleaned[k])] for k in names} for i in range(n)]

    # ---- 单请求执行 ----
    def _is_soft404(self, resp):
        """借用扫描器的软 404 判定（未校准过时返回 False）。"""
        try:
            return bool(self.s.is_soft404(resp))
        except Exception:
            return False

    def _do_request(self, req, vars_, state, req_index):
        requests_ = self._build_request(req, vars_)
        out = []
        for method, url, headers, body in requests_:
            method = (method or "GET").upper()
            allow_redirects = bool(req.get("redirects", True))
            kwargs = {"headers": headers or None, "allow_redirects": allow_redirects}
            # 旧实现：非 POST 一律走 GET，PUT/PATCH/DELETE 模板被静默降级成 GET，
            # 既打不到真实方法，也会把「200 命中」误判成漏洞。
            started = time.monotonic()
            if body is not None and method in ("POST", "PUT", "PATCH"):
                r = self.s.request_method(method, url, data=body, **kwargs)
            else:
                r = self.s.request_method(method, url, **kwargs)
            elapsed = time.monotonic() - started
            if r is None:
                continue
            # 真实耗时（秒）供 DSL duration/response_time：此前恒 0，
            # 时间型 matcher（duration > 5 之类）永远不命中。
            # 优先用请求层记录的 _wvs_elapsed（不含本地处理），
            # 没有时用本层墙钟。
            duration = float(getattr(r, "_wvs_elapsed", None) or elapsed)
            try:
                r._wvs_duration = duration
            except Exception:               # noqa: BLE001
                pass
            state.setdefault("durations", []).append(duration)
            if self._is_soft404(r):
                try:
                    r._wvs_soft404 = True
                except Exception:
                    pass
            ex = self._extract(req, r, vars_)
            state["extracted"].update(ex)
            state["responses"].append(r)
            out.append((r, url))
        return out

    # ---- 模板执行 ----
    def run_template(self, tpl):
        """执行单个模板。返回命中列表 [dict]，未命中返回 []。"""
        info = tpl.get("info", {}) or {}
        tpl_id = tpl.get("id", "")
        sev = SEV_MAP.get(str(info.get("severity", "info")).lower(), "INFO")
        name = info.get("name", tpl_id)
        category = info.get("category", "PoC验证")
        hits = []

        requests_ = tpl.get("http") or tpl.get("requests") or []
        if not requests_:
            return hits

        base = self._base_vars(tpl)
        state = {"extracted": {}, "responses": [], "payload": {},
                 "durations": []}
        # 每个线程用自己的 Session：多线程跑模板时，共享 jar 会让 A 模板的
        # Set-Cookie 串进 B 模板的请求，也会互相清空对方刚拿到的会话。
        sess = self.s.thread_session()
        cookie_snapshot = _snapshot_cookies(sess)

        try:
            for req in requests_:
                if not isinstance(req, dict):
                    continue
                # cookie 复用控制：默认不跨请求复用，cookie:true 时保留
                if not req.get("cookie"):
                    _restore_cookies(sess, cookie_snapshot)
                combos = self._payload_combos(req)
                for combo in combos:
                    vars_ = self._vars_with(tpl, req, base, payload=combo,
                                           extracted=state["extracted"])
                    state["payload"] = combo or {}
                    responses = self._do_request(req, vars_, state, len(state["responses"]))
                    # v14: raw 多请求模板（raw: [req1, req2, ...] 或 req-condition）
                    # nuclei 的语义是「按顺序发完再判定」，
                    # 并用 status_code_1/body_1 这类带下标字段回溯前面的响应。
                    multi = bool(req.get("req-condition")) or (
                        isinstance(req.get("raw"), list) and len(req["raw"]) > 1)
                    targets = responses[-1:] if multi else responses
                    for r, url in targets:
                        if self._match(req, r, state, len(state["responses"])):
                            evidence = f"{req.get('method', 'GET').upper()} {url} -> {r.status_code}"
                            hits.append({
                                "id": tpl_id,
                                "name": name,
                                "category": category,
                                "severity": sev,
                                "url": url,
                                "evidence": evidence,
                                "confidence": "确认" if sev in ("HIGH", "CRITICAL") else "疑似",
                            })
                            # 命中即停：避免同模板多路径/多请求重复报告
                            return hits
        finally:
            _restore_cookies(sess, cookie_snapshot)
        return hits


def _snapshot_cookies(session):
    try:
        return {c.name: c.value for c in session.cookies}
    except Exception:
        return {}


def _restore_cookies(session, snap):
    try:
        session.cookies.clear()
        for k, v in snap.items():
            session.cookies.set(k, v)
    except Exception:
        pass


def _json_get(data, path):
    """极简 JSONPath：支持 a.b[0].c 这类点分+下标路径。"""
    cur = data
    for part in re.split(r"(?<!\\)\.", path):
        part = part.strip()
        m = re.match(r"^([^\[\]]+)\[(\d+)\]$", part)
        if m:
            key, idx = m.group(1), int(m.group(2))
            if isinstance(cur, dict):
                cur = cur.get(key)
            else:
                return None
            if isinstance(cur, list) and idx < len(cur):
                cur = cur[idx]
            else:
                return None
        else:
            if isinstance(cur, dict):
                cur = cur.get(part)
            elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                cur = cur[int(part)]
            else:
                return None
    return cur
