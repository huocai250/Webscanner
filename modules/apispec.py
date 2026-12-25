"""
OpenAPI / Swagger 规范驱动测试模块（v14，主动只读）
Author: 火柴 | GitHub: huocai250

与 apidocs 的区别：apidocs 只回答「文档是否暴露」，本模块把文档吃进去——
解析 basePath/servers、路径、以及每个方法在 query/path/header/body 里声明的
参数名，然后把真实端点注册进 ctx.injection_points，后续 SQLi / XSS / NoSQLi
等模块就能直接打到文档描述的实际接口，而不是靠爬虫在首页瞎猜。

三个动作：
  1) 注册注入点：ctx.add_injection_point(url, method, {参数名: "1"}, "api")
  2) 未授权检测：带当前身份应被拦截（401/403），用「去掉 Cookie/Authorization
     的干净 session」重放却 200 -> CRITICAL「API 端点缺少鉴权」
  3) 规范自己声明 security: [] / securityDefinitions 为空，端点又能匿名访问
     -> MEDIUM（同一份规范只报一条，避免每个端点刷一条）

开销控制：最多测 80 个端点、每端点最多注册 6 个参数；写方法（POST/PUT/PATCH/
DELETE）不重放写操作，改用 GET 探测（不真的改动业务数据）；所有请求仍走
BaseScanner.request，受作用域、限速与请求预算约束。

逐接口测参（B 组完善）：除注册注入点外，对 GET 端点的 query 参数逐个做
只读测参——字符串参数发无害 canary 看是否在 HTML 中反射、数值/布尔参数
发类型错误值看是否 500/泄露堆栈、必填参数省略看是否仍 200。参数样本值
按 schema 类型/example/enum 生成（不再一律填 "1"），requestBody 生成
示例 JSON 供后续模块参考。规范也可导入：config.api_spec_file（本地
JSON/YAML 文件）或 config.api_spec_url（仅作用域内 URL），导入的规范
优先于路径猜测；passive 模式整模块不运行。
"""
import json
import os
import re
import threading
from urllib.parse import urlencode, urlparse

from core.categories import Category
from core.colors import log
from core.scanner import BaseScanner, build_anon_session

try:                       # YAML 规范（openapi.yaml 之类）为可选项
    import yaml
except Exception:          # 未安装 PyYAML 时只处理 JSON 规范
    yaml = None

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")

# 常见 OpenAPI / Swagger 规范位置（registry.PAYLOAD_TABLE 会统计本常量）
SPEC_PATHS = [
    "/swagger.json",
    "/openapi.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api-docs",
    "/swagger/v1/swagger.json",
    "/api/swagger.json",
    "/api/openapi.json",
    "/api/v1/openapi.json",
    "/.well-known/openapi.json",
    "/openapi.yaml",
    "/swagger.yaml",
]

# --------------------------------------------------------------------
# 解析（模块级纯函数，便于单元测试）
# --------------------------------------------------------------------
def _loads(text):
    """把规范正文解析成 dict：先 JSON，失败再试 YAML（装了 PyYAML 才试）。"""
    text = (text or "").strip()
    if not text:
        return None
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    if yaml is not None:
        try:
            data = yaml.safe_load(text)
            if isinstance(data, dict):
                return data
        except Exception:
            return None
    return None


def _resolve_ref(spec, ref):
    """解析本地 $ref（#/definitions/X 或 #/components/schemas/X）。"""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    node = spec
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return None
    return node if isinstance(node, dict) else None


def _schema_props(spec, schema, depth=0):
    """递归取 schema 下的属性名（顶层 + 嵌套两层），用于 body 参数。"""
    out = []
    if not isinstance(schema, dict) or depth > 2:
        return out
    if "$ref" in schema:
        schema = _resolve_ref(spec, schema.get("$ref")) or {}
    props = schema.get("properties")
    if isinstance(props, dict):
        for name, sub in props.items():
            out.append(name)
            if isinstance(sub, dict):
                out.extend(_schema_props(spec, sub, depth + 1))
    for combiner in ("allOf", "oneOf", "anyOf"):
        subs = schema.get(combiner)
        if isinstance(subs, list):
            for sub in subs:
                out.extend(_schema_props(spec, sub, depth + 1))
    items = schema.get("items")
    if isinstance(items, dict):
        out.extend(_schema_props(spec, items, depth + 1))
    return out


# 测参 canary：纯字母数字标记，反射检测用，不含任何注入字符
PARAM_CANARY = "wvsApiCanary7f3"

# 参数异常响应里的堆栈/报错特征（registry.PAYLOAD_TABLE 统计本常量）
PARAM_ERROR_PATTERNS = [
    "traceback (most recent call last)",
    "stack trace",
    "nullpointerexception",
    "numberformatexception",
    "you have an error in your sql syntax",
    "sqlstate",
    "ora-0",
    "pg_query",
    "unhandled exception",
    "internal server error",
]


def _deref(spec, node):
    """解开一层 $ref（非 $ref 原样返回）。"""
    if isinstance(node, dict) and "$ref" in node:
        return _resolve_ref(spec, node.get("$ref")) or {}
    return node if isinstance(node, dict) else {}


def sample_value(spec, schema):
    """按 schema 生成类型正确的样本值（字符串形式，供 query/path 使用）。

    优先级：example > default > enum[0] > 按 type/format 生成。
    此前所有参数一律填 "1"，整数参数还行，email/date/uuid 类参数
    会被服务端校验直接 400，后续注入模块根本打不到业务逻辑。
    """
    schema = _deref(spec, schema)
    if not schema:
        return "1"
    for key in ("example", "default"):
        if schema.get(key) is not None:
            return str(schema[key])
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return str(enum[0])
    for combiner in ("allOf", "oneOf", "anyOf"):
        subs = schema.get(combiner)
        if isinstance(subs, list) and subs:
            return sample_value(spec, subs[0])
    typ = (schema.get("type") or "").lower()
    fmt = (schema.get("format") or "").lower()
    if typ in ("integer", "int", "long"):
        return "1"
    if typ in ("number", "float", "double"):
        return "1.5"
    if typ == "boolean":
        return "true"
    if typ == "array":
        return sample_value(spec, schema.get("items") or {})
    if fmt == "email":
        return "wvs@example.com"
    if fmt == "date":
        return "2026-01-01"
    if fmt == "date-time":
        return "2026-01-01T00:00:00Z"
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    if fmt in ("uri", "url"):
        return "https://example.com/"
    return "1"


def build_example_body(spec, schema, depth=0):
    """按 requestBody schema 生成示例 JSON 对象（嵌套两层封顶）。"""
    schema = _deref(spec, schema)
    if not schema or depth > 3:
        return None
    for key in ("example", "default"):
        if schema.get(key) is not None:
            return schema[key]
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0]
    for combiner in ("allOf", "oneOf", "anyOf"):
        subs = schema.get(combiner)
        if isinstance(subs, list) and subs:
            if combiner == "allOf":       # 合并各子 schema 的属性
                merged = {}
                for sub in subs:
                    part = build_example_body(spec, sub, depth + 1)
                    if isinstance(part, dict):
                        merged.update(part)
                return merged or None
            return build_example_body(spec, subs[0], depth + 1)
    typ = (schema.get("type") or "").lower()
    props = schema.get("properties")
    if typ == "object" or isinstance(props, dict):
        out = {}
        for name, sub in (props or {}).items():
            out[name] = build_example_body(spec, sub, depth + 1)
        return out
    if typ == "array":
        item = build_example_body(spec, schema.get("items") or {}, depth + 1)
        return [item] if item is not None else []
    if typ in ("", "string") and not (schema.get("format") or ""):
        return "wvs"               # body 示例里的字符串用可读标记
    raw = sample_value(spec, schema)
    if typ in ("integer", "int", "long"):
        return int(raw)
    if typ in ("number", "float", "double"):
        return float(raw)
    if typ == "boolean":
        return raw == "true"
    return raw


def classify_param_response(status, body, canary=PARAM_CANARY):
    """逐参数测参的响应分类（纯函数）：reflected / error / ok。"""
    text = body or ""
    low = text.lower()
    if status and status >= 500 and any(p in low for p in PARAM_ERROR_PATTERNS):
        return "error"
    if canary and canary in text:
        return "reflected"
    return "ok"


def load_spec_text(text):
    """解析导入的规范文本（JSON/YAML），不是合法规范返回 None。"""
    data = _loads(text)
    if isinstance(data, dict) and isinstance(data.get("paths"), dict):
        return data
    return None


def load_spec_file(path):
    """从本地文件导入 OpenAPI/Swagger 规范（JSON/YAML，大小封顶 5MB）。"""
    with open(path, encoding="utf-8", errors="ignore") as f:
        return load_spec_text(f.read(5 * 1024 * 1024))


def _param_detail(spec, param):
    """一条 parameter 的测参元数据：位置/类型/必填/样本值。"""
    param = _deref(spec, param)
    schema = _deref(spec, param.get("schema") or param)  # OAS2 类型在参数本身
    return {
        "name": param.get("name") or "",
        "in": (param.get("in") or "").lower(),
        "type": (schema.get("type") or param.get("type") or "string").lower(),
        "format": (schema.get("format") or "").lower(),
        "required": bool(param.get("required")),
        "sample": sample_value(spec, schema if schema else param),
    }


def _collect_param(spec, param, params, headers, details=None):
    """把一条 parameter 拆进 params（query/path/formData/body 属性）或 headers。

    details 非空时同步记录测参元数据（类型/必填/样本值），params 里的
    值改为类型正确的样本（见 sample_value），不再一律 "1"。
    """
    if not isinstance(param, dict):
        return
    param = _deref(spec, param)
    name = param.get("name")
    where = (param.get("in") or "").lower()
    if not name:
        return
    if where == "header":
        headers[name] = sample_value(spec, param.get("schema") or param)
        return
    if where == "body":          # OpenAPI 2：body 用 schema 描述字段
        for prop in _schema_props(spec, param.get("schema")):
            params.setdefault(prop, "1")
            if details is not None:
                details.append({"name": prop, "in": "body", "type": "string",
                                "format": "", "required": False,
                                "sample": "1"})
        return
    if where in ("query", "path", "formdata", "cookie"):
        detail = _param_detail(spec, param)
        params[name] = detail["sample"]
        if details is not None:
            details.append(detail)


def _body_props(spec, request_body):
    """OpenAPI 3：从 requestBody.content 里抠出属性名。"""
    out = []
    request_body = _deref(spec, request_body)
    content = request_body.get("content")
    if not isinstance(content, dict):
        return out
    for media, body in content.items():
        if not isinstance(body, dict):
            continue
        out.extend(_schema_props(spec, body.get("schema")))
    return out


def _request_body_example(spec, request_body):
    """OpenAPI 3：requestBody 的示例 JSON + 媒体类型列表。"""
    request_body = _deref(spec, request_body)
    content = request_body.get("content")
    if not isinstance(content, dict):
        return None, []
    media_types = list(content.keys())
    for body in content.values():
        if isinstance(body, dict) and body.get("schema"):
            example = build_example_body(spec, body["schema"])
            if example is not None:
                return example, media_types
    return None, media_types


def _spec_base(spec):
    """OpenAPI 2 取 basePath，OpenAPI 3 取 servers[0].url 的路径部分。"""
    base = spec.get("basePath")
    if isinstance(base, str) and base.strip():
        return base.strip()
    servers = spec.get("servers")
    if isinstance(servers, list) and servers:
        first = servers[0]
        url = first.get("url") if isinstance(first, dict) else None
        if isinstance(url, str) and url.strip():
            url = url.strip()
            variables = first.get("variables") if isinstance(first, dict) else None
            if isinstance(variables, dict):
                for var, meta in variables.items():
                    default = meta.get("default") if isinstance(meta, dict) else None
                    if default is not None:
                        url = url.replace("{" + var + "}", str(default))
            if url.startswith(("http://", "https://")):
                return urlparse(url).path or ""
            return url
    return ""


def spec_declares_security(spec):
    """规范是否声明了任何鉴权方式（全局或端点级）。"""
    if not isinstance(spec, dict):
        return False
    if spec.get("security") or spec.get("securityDefinitions"):
        return True
    comps = spec.get("components")
    if isinstance(comps, dict) and comps.get("securitySchemes"):
        return True
    paths = spec.get("paths")
    if isinstance(paths, dict):
        for item in paths.values():
            if not isinstance(item, dict):
                continue
            for method in HTTP_METHODS:
                op = item.get(method)
                if isinstance(op, dict) and op.get("security"):
                    return True
    return False


def parse_spec(spec):
    """把 OpenAPI 2/3 文档解析成端点列表。

    返回 list[dict]，每个元素：
        {"path": "/users/{id}", "method": "GET", "base": "/api",
         "params": {"id": "1", "verbose": "true"},  # 类型正确的样本值
         "headers": {"X-Trace": "wvs"},             # header 参数（不当查询参数测）
         "param_details": [{"name","in","type","format","required","sample"}],
         "body_example": {...} | None,              # requestBody 示例 JSON
         "content_types": ["application/json"],
         "security_required": True/False/None,      # 端点级 security 声明
         "responses": ["200", "404"],
         "summary": "获取用户"}
    """
    if not isinstance(spec, dict):
        return []
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return []
    base = _spec_base(spec)
    out = []
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        item = _deref(spec, item)
        shared = item.get("parameters") or []
        for method in HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            params, headers, details = {}, {}, []
            for param in list(shared) + list(op.get("parameters") or []):
                _collect_param(spec, param, params, headers, details)
            body_example, content_types = _request_body_example(
                spec, op.get("requestBody"))
            for prop in _body_props(spec, op.get("requestBody")):
                params.setdefault(prop, "1")
                if all(d["name"] != prop for d in details):
                    details.append({"name": prop, "in": "body",
                                    "type": "string", "format": "",
                                    "required": False, "sample": "1"})
            # 端点级 servers 覆盖全局 base（OAS3 允许 per-operation servers）
            op_base = base
            if isinstance(op.get("servers"), list) and op["servers"]:
                op_base = _spec_base({"servers": op["servers"]}) or base
            security = op.get("security")
            out.append({
                "path": path,
                "method": method.upper(),
                "base": op_base,
                "params": params,
                "headers": headers,
                "param_details": details,
                "body_example": body_example,
                "content_types": content_types,
                "security_required": (bool(security)
                                      if security is not None else None),
                "responses": sorted(str(k) for k in (op.get("responses") or {})),
                "summary": (op.get("summary") or op.get("operationId") or "").strip(),
            })
    return out


# --------------------------------------------------------------------
# 会话 / URL 助手
# --------------------------------------------------------------------
def _request_with_session(scanner, sess, method, url, **kwargs):
    """临时把当前线程会话换成 sess，再走 scanner.request。

    这样匿名重放仍然享受 request() 里的作用域校验、限速、重试与请求预算，
    而不是绕过框架直接裸发。
    """
    ctx = scanner.ctx
    local = getattr(ctx, "_tls", None)
    if local is None:
        local = threading.local()
        ctx._tls = local
    prev = getattr(local, "session", None)
    local.session = sess
    try:
        return scanner.request(method, url, **kwargs)
    finally:
        if prev is not None:
            local.session = prev
        else:
            try:
                del local.session
            except AttributeError:
                pass


def build_endpoint_url(target, base, path, query=None):
    """拼出端点的绝对 URL（base 可能是 /api、/api/v1 或绝对地址）。"""
    root = (target or "").rstrip("/")
    base = (base or "").strip()
    if base.startswith(("http://", "https://")):
        root = base.rstrip("/")
    elif base:
        root = root + "/" + base.strip("/")
    p = path if path.startswith("/") else "/" + path
    url = root + p
    if query:
        url += "?" + urlencode(query)
    return url


def _materialize(target, ep):
    """把路径模板里的 {id} 换成 1，并拆出需要作为查询参数发送的部分。"""
    path = ep.get("path") or "/"
    names = re.findall(r"\{([^}/]+)\}", path)
    samples = {d["name"]: d["sample"]
               for d in ep.get("param_details") or [] if d.get("in") == "path"}
    for name in names:
        path = path.replace("{" + name + "}",
                            samples.get(name) or (ep.get("params") or {}).get(name, "1"))
    path = re.sub(r"\{[^}/]*\}", "1", path)
    query = {k: v for k, v in (ep.get("params") or {}).items() if k not in names}
    return build_endpoint_url(target, ep.get("base"), path, query), query


# --------------------------------------------------------------------
# 扫描器
# --------------------------------------------------------------------
class APISpecScanner(BaseScanner):
    name = "apispec"
    passive = False            # 批量端点重放探测，非被动

    MAX_ENDPOINTS = 80         # 最多测试的端点数（避免打爆目标）
    MAX_PARAMS_PER_ENDPOINT = 6
    MAX_SPECS = 3
    MAX_PARAM_PROBES = 60      # 逐接口测参的总请求上限
    MAX_PARAM_PROBES_PER_ENDPOINT = 4

    def __init__(self, ctx):
        super().__init__(ctx)
        self._anon = None
        self._anon_lock = threading.Lock()
        self._param_probes = 0
        self._param_lock = threading.Lock()

    # ---- 主流程 ------------------------------------------------------
    def run(self):
        log("INFO", "OpenAPI 规范驱动测试（解析 -> 注册注入点 -> 匿名重放 -> 逐参测参）...")
        if getattr(self.config, "passive", False):
            log("INFO", "  被动模式跳过 API 规范探测")
            return
        specs = self._discover()
        if not specs:
            log("INFO", "  未发现可解析的 OpenAPI/Swagger 规范")
            return

        endpoints = self._collect(specs)
        total = len(endpoints)
        if not total:
            self.add(Category.API_SPEC, "INFO",
                     "发现 OpenAPI 规范但未解析出任何端点",
                     url=specs[0][0], confidence="信息", tag="apispec:summary")
            return

        cap = int(getattr(self.config, "max_endpoints", self.MAX_ENDPOINTS)
                  or self.MAX_ENDPOINTS)
        tested = endpoints[:cap] if cap > 0 else endpoints
        log("INFO", f"  解析到 {total} 个端点，注册并测试前 {len(tested)} 个")
        self._register(tested)
        self.map(self._probe_endpoint, tested)

        self.add(Category.API_SPEC, "INFO",
                 f"发现 {total} 个 API 端点（来自 {len(specs)} 份规范，"
                 f"已注册为注入点并测试 {len(tested)} 个）",
                 evidence="; ".join(p for p, _ in specs), url=specs[0][0],
                 confidence="信息", tag="apispec:summary")

    def _discover(self):
        """导入的规范优先，其次探测 SPEC_PATHS。返回 [(来源, dict), ...]。

        导入来源：config.api_spec_file（本地 JSON/YAML）/
        config.api_spec_url（仅作用域内 URL，作用域外拒绝拉取，
        避免规范导入变成 SSRF 跳板）。
        """
        found = []
        spec_file = (getattr(self.config, "api_spec_file", None)
                     or getattr(self.config, "apispec_file", None))
        if spec_file:
            try:
                data = load_spec_file(spec_file)
            except OSError as e:
                data = None
                log("WARN", f"  API 规范文件导入失败: {e}")
            if data:
                log("INFO", f"  已导入 API 规范文件: {spec_file}"
                            f"（{len(data['paths'])} 条路径）")
                found.append((f"file:{os.path.basename(str(spec_file))}", data))
        spec_url = (getattr(self.config, "api_spec_url", None)
                    or getattr(self.config, "apispec_url", None))
        if spec_url and len(found) < self.MAX_SPECS:
            if self._scope_blocked(spec_url):
                log("WARN", "  api_spec_url 在作用域外，拒绝拉取")
            else:
                resp = self.get(spec_url)
                data = load_spec_text((resp.text or "")[:2000000]) if resp else None
                if data:
                    log("INFO", f"  已导入 API 规范 URL: {spec_url}")
                    found.append((spec_url, data))
        if found:
            return found[:self.MAX_SPECS]
        for path in SPEC_PATHS:
            url = self.url(path)
            resp = self.probe_get(url)
            if resp is None or resp.status_code != 200:
                continue
            data = _loads((resp.text or "")[:400000])
            if not isinstance(data, dict) or not isinstance(data.get("paths"), dict):
                continue
            log("INFO", f"  命中 API 规范: {path}（{len(data['paths'])} 条路径）")
            found.append((url, data))
            if len(found) >= self.MAX_SPECS:
                break
        return found

    def _collect(self, specs):
        """合并多份规范的端点，按 (method, path, base) 去重。"""
        out, seen = [], set()
        for spec_url, spec in specs:
            secure = spec_declares_security(spec)
            for ep in parse_spec(spec):
                key = (ep["method"], ep["path"], ep["base"])
                if key in seen:
                    continue
                seen.add(key)
                ep["spec_url"] = spec_url
                ep["secure"] = secure
                out.append(ep)
        return out

    # ---- 动作一：注册注入点 ------------------------------------------
    def _register(self, endpoints):
        count = 0
        for ep in endpoints:
            url, _ = _materialize(self.target, ep)
            # 无参端点也要登记：authz 的对比集靠 discovered_urls，
            # 只登记带参注入点会漏掉 /api/users 这类接口
            if ep["method"] == "GET":
                self.ctx.add_discovered_url(url)
            for pname in list(ep["params"])[: self.MAX_PARAMS_PER_ENDPOINT]:
                # add_injection_point(url, method, params, source)
                # 样本值按 schema 类型生成，注入模块拿到的是合法形态的值
                self.ctx.add_injection_point(
                    url, ep["method"], {pname: ep["params"][pname]}, "api")
                count += 1
        if count:
            log("INFO", f"  已注册 {count} 个注入点（供 SQLi/XSS 等模块复用）")

    # ---- 动作二/三：匿名重放 -----------------------------------------
    def _probe_endpoint(self, ep):
        self._probe_params(ep)
        url, query = _materialize(self.target, ep)
        # 写方法不重放写操作，降级成 GET 只读探测
        verb = ep["method"] if ep["method"] in ("GET", "HEAD", "OPTIONS") else "GET"
        req_url = url.split("?", 1)[0]
        anon = self._anon_request(verb, req_url, params=query or None)
        if anon is None or anon.status_code != 200 or not (anon.text or "").strip():
            return None
        if self.is_soft404(anon):
            return None

        tag = f"api-noauth:{ep['method']}:{ep['path']}"
        has_cred = bool(getattr(self.config, "cookies", None)
                        or getattr(self.config, "headers", None))

        if has_cred:
            authed = self.request(verb, req_url, params=query or None)
            if authed is not None and authed.status_code in (401, 403):
                log("VULN", f"[API 未鉴权] {ep['method']} {ep['path']}")
                self.add(Category.API_SPEC, "CRITICAL",
                         f"API 端点缺少鉴权：{ep['method']} {ep['path']} 带凭据访问返回 "
                         f"{authed.status_code}，去掉 Cookie/Authorization 后返回 200",
                         evidence=(f"authed={authed.status_code} anon=200 "
                                   f"len={len(anon.text or '')} @ {url}"),
                         url=url, confidence="确认", tag=tag)
                return url

        if not ep.get("secure"):
            # 规范自己没声明任何鉴权方式，端点又能匿名访问
            netloc = urlparse(ep.get("spec_url") or self.target).netloc
            if self.add(Category.API_SPEC, "MEDIUM",
                        f"API 规范未声明鉴权方式（security/securityDefinitions 为空），"
                        f"端点 {ep['method']} {ep['path']} 可匿名访问",
                        evidence=f"HTTP 200 @ {url}（规范: {ep.get('spec_url')}）",
                        url=url, confidence="疑似", tag=f"api-nosec:{netloc}"):
                log("VULN", f"[API 规范无鉴权声明] {ep['path']}")
            return url
        return None

    # ---- 动作四：逐接口测参（只读 GET）-------------------------------
    def _claim_param_probe(self):
        cap = int(getattr(self.config, "api_param_max", 0)
                  or self.MAX_PARAM_PROBES)
        with self._param_lock:
            if self._param_probes >= cap:
                return False
            self._param_probes += 1
            return True

    def _probe_params(self, ep):
        """对 GET 端点的 query 参数逐个测参（写方法不重放，见模块头）。

        三类只读探针：canary 反射（HTML）、类型错误值（500/堆栈）、
        必填省略（仍 200）。每端点最多 4 个参数、全局封顶。
        """
        if ep["method"] != "GET":
            return
        details = [d for d in ep.get("param_details") or []
                   if d.get("in") == "query"][:self.MAX_PARAM_PROBES_PER_ENDPOINT]
        if not details:
            return
        url, query = _materialize(self.target, ep)
        url = url.split("?", 1)[0]   # 查询串只走 params，避免重复参数取首值
        baseline = None
        for detail in details:
            if not self._claim_param_probe():
                return
            name, typ = detail["name"], detail.get("type") or "string"
            probe_query = dict(query)
            if typ in ("integer", "number", "boolean"):
                probe_query[name] = "wvs-not-a-" + typ
                resp = self.request("GET", url, params=probe_query)
                if resp is not None and classify_param_response(
                        resp.status_code, resp.text, canary="") == "error":
                    log("VULN", f"[API 参数异常] {ep['path']} 参数 {name}")
                    self.add(Category.API_SPEC, "MEDIUM",
                             f"API 参数类型校验缺失：{ep['method']} {ep['path']} "
                             f"参数 {name}（声明 {typ}）传非{typ}值返回 "
                             f"{resp.status_code} 并泄露堆栈/报错信息",
                             evidence=f"{name}={probe_query[name]} -> "
                                      f"{resp.status_code} @ {url}",
                             url=url, confidence="疑似",
                             tag=f"api-param-type:{ep['path']}:{name}")
            elif typ == "string":
                probe_query[name] = PARAM_CANARY
                resp = self.request("GET", url, params=probe_query)
                if resp is not None and resp.status_code == 200 \
                        and classify_param_response(
                            resp.status_code, resp.text) == "reflected":
                    ctype = (resp.headers.get("Content-Type") or "").lower()
                    if "html" in ctype:
                        log("VULN", f"[API 参数反射] {ep['path']} 参数 {name}")
                        self.add(Category.API_SPEC, "LOW",
                                 f"API 参数反射：{ep['method']} {ep['path']} 参数 "
                                 f"{name} 的值未编码反射进 HTML 响应"
                                 "（潜在 XSS 面，需结合上下文确认）",
                                 evidence=f"{name}={PARAM_CANARY} reflected @ {url}",
                                 url=url, confidence="疑似",
                                 tag=f"api-param-reflect:{ep['path']}:{name}")
            if detail.get("required"):
                if baseline is None:
                    baseline = self.request("GET", url, params=query or None)
                if baseline is not None and baseline.status_code == 200 \
                        and self._claim_param_probe():
                    omitted = {k: v for k, v in query.items() if k != name}
                    resp = self.request("GET", url, params=omitted or None)
                    if resp is not None and resp.status_code == 200 \
                            and len(resp.text or "") >= 80:
                        self.add(Category.API_SPEC, "LOW",
                                 f"API 必填参数未强制校验：{ep['method']} "
                                 f"{ep['path']} 省略必填参数 {name} 仍返回 200",
                                 evidence=f"omit {name} -> 200 @ {url}",
                                 url=url, confidence="疑似",
                                 tag=f"api-param-required:{ep['path']}:{name}")

    # ---- 无凭据会话 --------------------------------------------------
    def _anon_request(self, method, url, **kwargs):
        return _request_with_session(self, self._anon_session(), method, url, **kwargs)

    def _anon_session(self):
        with self._anon_lock:
            if self._anon is None:
                # 匿名会话：Cookie/Authorization/自定义凭据头全剥
                self._anon = build_anon_session(self.config)
            sess = self._anon
        # 每次重放前清掉服务端此前下发的 Cookie（保持「无凭据」身份）
        try:
            sess.cookies.clear()
        except Exception:
            pass
        return sess
