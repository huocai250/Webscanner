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
"""
import json
import re
import threading
from urllib.parse import urlencode, urlparse

from core.categories import Category
from core.colors import log
from core.scanner import BaseScanner, build_session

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
    items = schema.get("items")
    if isinstance(items, dict):
        out.extend(_schema_props(spec, items, depth + 1))
    return out


def _collect_param(spec, param, params, headers):
    """把一条 parameter 拆进 params（query/path/formData/body 属性）或 headers。"""
    if not isinstance(param, dict):
        return
    if "$ref" in param:
        param = _resolve_ref(spec, param.get("$ref")) or {}
    name = param.get("name")
    where = (param.get("in") or "").lower()
    if not name:
        return
    if where == "header":
        headers[name] = "1"
        return
    if where == "body":          # OpenAPI 2：body 用 schema 描述字段
        for prop in _schema_props(spec, param.get("schema")):
            params.setdefault(prop, "1")
        return
    if where in ("query", "path", "formdata", "cookie"):
        params[name] = "1"


def _body_props(spec, request_body):
    """OpenAPI 3：从 requestBody.content 里抠出属性名。"""
    out = []
    if not isinstance(request_body, dict):
        return out
    content = request_body.get("content")
    if not isinstance(content, dict):
        return out
    for media, body in content.items():
        if not isinstance(body, dict):
            continue
        out.extend(_schema_props(spec, body.get("schema")))
    return out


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
         "params": {"id": "1", "verbose": "1"},   # query/path/formData/body 属性
         "headers": {"X-Trace": "1"},             # header 参数名（不当查询参数测）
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
        shared = item.get("parameters") or []
        for method in HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            params, headers = {}, {}
            for param in list(shared) + list(op.get("parameters") or []):
                _collect_param(spec, param, params, headers)
            for prop in _body_props(spec, op.get("requestBody")):
                params.setdefault(prop, "1")
            out.append({
                "path": path,
                "method": method.upper(),
                "base": base,
                "params": params,
                "headers": headers,
                "summary": (op.get("summary") or op.get("operationId") or "").strip(),
            })
    return out


# --------------------------------------------------------------------
# 会话 / URL 助手
# --------------------------------------------------------------------
def _drop_auth_headers(sess):
    """清掉会话上可能带来身份的请求头。"""
    for name in list(sess.headers.keys()):
        if name.lower() in ("authorization", "cookie", "proxy-authorization"):
            sess.headers.pop(name, None)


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
    for name in names:
        path = path.replace("{" + name + "}", "1")
    path = re.sub(r"\{[^}/]*\}", "1", path)
    query = {k: v for k, v in (ep.get("params") or {}).items() if k not in names}
    return build_endpoint_url(target, ep.get("base"), path, query), query


# --------------------------------------------------------------------
# 扫描器
# --------------------------------------------------------------------
class APISpecScanner(BaseScanner):
    name = "apispec"
    passive = True             # 只做读取与只读重放，被动模式下也安全

    MAX_ENDPOINTS = 80         # 最多测试的端点数（避免打爆目标）
    MAX_PARAMS_PER_ENDPOINT = 6
    MAX_SPECS = 3

    def __init__(self, ctx):
        super().__init__(ctx)
        self._anon = None
        self._anon_lock = threading.Lock()

    # ---- 主流程 ------------------------------------------------------
    def run(self):
        log("INFO", "OpenAPI 规范驱动测试（解析 -> 注册注入点 -> 匿名重放）...")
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
        """探测 SPEC_PATHS，返回 [(规范 URL, 解析后的 dict), ...]。"""
        found = []
        for path in SPEC_PATHS:
            url = self.url(path)
            resp = self.probe_get(url)
            if not resp or resp.status_code != 200:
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
            for pname in list(ep["params"])[: self.MAX_PARAMS_PER_ENDPOINT]:
                # add_injection_point(url, method, params, source)
                self.ctx.add_injection_point(url, ep["method"], {pname: "1"}, "api")
                count += 1
        if count:
            log("INFO", f"  已注册 {count} 个注入点（供 SQLi/XSS 等模块复用）")

    # ---- 动作二/三：匿名重放 -----------------------------------------
    def _probe_endpoint(self, ep):
        url, query = _materialize(self.target, ep)
        # 写方法不重放写操作，降级成 GET 只读探测
        verb = ep["method"] if ep["method"] in ("GET", "HEAD", "OPTIONS") else "GET"
        anon = self._anon_request(verb, url, params=query or None)
        if not anon or anon.status_code != 200 or not (anon.text or "").strip():
            return None
        if self.is_soft404(anon):
            return None

        tag = f"api-noauth:{ep['method']}:{ep['path']}"
        has_cred = bool(getattr(self.config, "cookies", None)
                        or getattr(self.config, "headers", None))

        if has_cred:
            authed = self.request(verb, url, params=query or None)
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

    # ---- 无凭据会话 --------------------------------------------------
    def _anon_request(self, method, url, **kwargs):
        return _request_with_session(self, self._anon_session(), method, url, **kwargs)

    def _anon_session(self):
        with self._anon_lock:
            if self._anon is None:
                sess = build_session(self.config)
                try:
                    sess.cookies.clear()
                except Exception:
                    pass
                _drop_auth_headers(sess)
                self._anon = sess
            sess = self._anon
        # 每次重放前清掉服务端此前下发的 Cookie（保持「无凭据」身份）
        try:
            sess.cookies.clear()
        except Exception:
            pass
        return sess
