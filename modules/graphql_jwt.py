"""
GraphQL / JWT 检测面增强（优化项 9，只检测不利用）。

已有模块的缺口（实测代码后确认）：
  - modules/graphql.py 只查 introspection，且靠子串判定
    （错误响应里出现 "__schema" 也会误报）；
  - modules/graphql_deep.py 有字段建议/批量，但判定同样靠子串计数，
    且与 graphql.py 各自猜端点、重复请求；
  - modules/jwt_check.py 的弱密钥校验被 exploit 开关挡住
    （--no-exploit 时连离线字典校验都不做），且不查已过期 exp、
    kid 注入特征只在 graphql_deep 的 JWTAdvancedScanner 里报
    「含 kid」一句，不分特征。

本模块补齐并提供可测纯函数：
  GraphQL：内省开启、批量查询（batching）、字段建议泄露
           —— 主动 POST 探测，GraphQLJWTScanner passive=False；
  JWT：alg=none（含大小写变体/空签名）、弱密钥离线字典校验
       （本地 HMAC 比对，不在线爆破、不伪造 token 打业务）、
       kid 注入特征（路径穿越/SQL 元字符/空字节/远程 URL 等）、
       过期 / 无 exp / 异常时间声明
       —— 纯静态分析，JWTStaticScanner passive=True，
          只看配置与基线响应里的 token，--passive 下照常工作，
          --no-exploit 下也照常（本来就不利用）。

两个扫描器都注册进 core/registry.py；发现 tag 与旧模块对齐，
靠 ScanResult 的 tag 去重避免同问题重复上报。
Author: 火柴 | GitHub: huocai250
"""
import json
import re
import time

from core.scanner import BaseScanner
from core.colors import log

GQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/query",
             "/graphiql", "/graphql/console", "/gql"]

# 内省查询：只要 schema 骨架（类型名），不拉全量字段定义，够判定即可
INTROSPECTION_QUERY = {
    "query": "{__schema{queryType{name} mutationType{name} types{name kind}}}"
}
TYPENAME_QUERY = {"query": "{__typename}"}
# 批量查询：数组形式发两条无害 __typename
BATCHING_PAYLOAD = [{"query": "{__typename}"}, {"query": "{__typename}"}]
# 字段建议：故意拼错字段名，看服务端是否回 "Did you mean ..."
SUGGESTION_QUERY = {"query": "{ __schemaa }"}


# ---------------------------------------------------------------- GraphQL 纯函数

def parse_graphql_response(body):
    """把响应体（str/bytes/dict/list/Response-like）解析成 JSON 对象。

    解析不了返回 None。判定函数都走结构化解析，不再靠子串计数。
    """
    if body is None:
        return None
    if isinstance(body, (dict, list)):
        return body
    text = getattr(body, "text", body)
    if isinstance(text, bytes):
        text = text.decode("utf-8", "ignore")
    if not isinstance(text, str) or not text.strip():
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


def is_graphql_response(body) -> bool:
    """响应是否像 GraphQL：dict 带 data/errors，或批量数组。"""
    data = parse_graphql_response(body)
    if isinstance(data, dict):
        return "data" in data or "errors" in data
    if isinstance(data, list) and data:
        return all(isinstance(x, dict) and ("data" in x or "errors" in x)
                   for x in data)
    return False


def detect_introspection(body) -> bool:
    """内省是否开启：data.__schema 存在且带 queryType/types。

    错误响应里仅出现 "__schema" 字样（如建议泄露）不算内省开启。
    """
    data = parse_graphql_response(body)
    if not isinstance(data, dict):
        return False
    schema = (data.get("data") or {}).get("__schema")
    if not isinstance(schema, dict):
        return False
    return bool(schema.get("queryType") or schema.get("types"))


def introspection_type_count(body) -> int:
    data = parse_graphql_response(body)
    if isinstance(data, dict):
        schema = (data.get("data") or {}).get("__schema") or {}
        types = schema.get("types")
        if isinstance(types, list):
            return len(types)
    return 0


def detect_batching(body, expected: int = 2) -> bool:
    """批量查询是否被接受：响应是数组且每项都是 GraphQL 响应，
    至少 expected 项带 data（单对象响应/报错数组不算）。"""
    data = parse_graphql_response(body)
    if not isinstance(data, list) or len(data) < expected:
        return False
    with_data = [x for x in data
                 if isinstance(x, dict) and isinstance(x.get("data"), dict)]
    return len(with_data) >= expected


_SUGGESTION_RE = re.compile(
    r"Did you mean\s+(?:to use an inline fragment on\s+)?"
    r"[\"']?([A-Za-z_][A-Za-z0-9_]*)", re.I)


def detect_field_suggestions(body) -> list:
    """字段建议泄露：提取 errors 里 "Did you mean X" 的建议字段名。

    即使内省关闭，建议也能被用来逐步拼出 schema。
    """
    data = parse_graphql_response(body)
    messages = []
    if isinstance(data, dict):
        for err in data.get("errors") or []:
            if isinstance(err, dict):
                messages.append(str(err.get("message") or ""))
            else:
                messages.append(str(err))
    elif isinstance(body, str):
        messages.append(body)
    found = []
    for msg in messages:
        for m in _SUGGESTION_RE.finditer(msg):
            if m.group(1) not in found:
                found.append(m.group(1))
    return found


# ---------------------------------------------------------------- JWT 纯函数

def parse_jwt(token: str):
    """解析 JWT -> {"header","payload","signature","raw"}，失败返回 None。

    只解码不验签（验签在弱密钥校验里单独做）。
    """
    from modules.jwt_check import _b64d
    if not isinstance(token, str):
        return None
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64d(parts[0]) or b"{}")
        payload = json.loads(_b64d(parts[1]) or b"{}")
    except Exception:
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return {"header": header, "payload": payload,
            "signature": parts[2], "raw": token.strip()}


def find_jwts(text: str) -> list:
    """从文本里提取 JWT（去重保序）。"""
    from modules.jwt_check import JWT_RE
    seen, out = set(), []
    for tok in JWT_RE.findall(text or ""):
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


_KID_SQL_RE = re.compile(
    r"['\";]|--|\bunion\b|\bselect\b|\bor\s+1\s*=\s*1\b|/\*", re.I)


def kid_injection_features(header: dict) -> list:
    """kid 头的注入特征列表（纯静态，不发请求、不伪造 token）。

    返回特征名：path_traversal / absolute_path / sql_meta /
    null_byte / command_meta / remote_url / empty / non_string。
    kid 本身正常（普通 key id）时返回 []。
    """
    if not isinstance(header, dict) or "kid" not in header:
        return []
    kid = header.get("kid")
    if not isinstance(kid, str):
        return ["non_string"]
    if not kid.strip():
        return ["empty"]
    feats = []
    if "../" in kid or "..\\" in kid:
        feats.append("path_traversal")
    if kid.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:[\\/]", kid) \
            or "/etc/" in kid:
        feats.append("absolute_path")
    if "\x00" in kid or "%00" in kid.lower():
        feats.append("null_byte")
    if _KID_SQL_RE.search(kid):
        feats.append("sql_meta")
    if re.search(r"[|&`$()]|\$\(", kid):
        feats.append("command_meta")
    if re.match(r"https?://", kid, re.I):
        feats.append("remote_url")
    return feats


def _numeric_claim(payload: dict, name: str):
    v = payload.get(name)
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    return float(v)


def analyze_jwt(token: str, now: float = None, secrets=None,
                check_weak: bool = True) -> list:
    """JWT 静态分析 -> 发现列表（纯函数，离线）。

    每项 {code, severity, detail, evidence[, secret]}，code 取值：
    alg_none / alg_missing / empty_signature / weak_secret /
    kid_injection / kid_present / jku_x5u / no_exp / expired /
    exp_invalid / nbf_future / long_lived。
    弱密钥校验是本地 HMAC 字典比对（复用 jwt_check 内置表，
    secrets 可注入自定义表），不向服务端发任何请求。
    """
    parsed = parse_jwt(token)
    if parsed is None:
        return []
    header, payload = parsed["header"], parsed["payload"]
    now = time.time() if now is None else float(now)
    findings = []

    def add(code, severity, detail, evidence="", **extra):
        findings.append({"code": code, "severity": severity,
                         "detail": detail, "evidence": evidence, **extra})

    alg_raw = header.get("alg")
    alg = str(alg_raw or "").strip().lower()
    if alg_raw is None or alg == "":
        add("alg_missing", "HIGH", "JWT 头缺少 alg，服务端可能默认不验签",
            f"header={header}")
    elif alg == "none":
        add("alg_none", "HIGH",
            "JWT 使用 alg=none（无签名），签名可被绕过/伪造",
            f"header={header}")
    if not parsed["signature"] and alg != "none":
        add("empty_signature", "HIGH",
            f"JWT 签名段为空但 alg={alg_raw}，疑似未签名 token",
            f"alg={alg_raw}")

    # 弱密钥：离线字典校验（只检测，不伪造/不重放）
    if check_weak and alg in ("hs256", "hs384", "hs512"):
        from modules.jwt_check import BUILTIN_SECRETS, verify_hs
        candidates = list(secrets) if secrets is not None \
            else list(BUILTIN_SECRETS)
        for secret in candidates:
            if verify_hs(parsed["raw"], str(secret)):
                add("weak_secret", "CRITICAL",
                    "JWT HS 签名密钥在常用弱密钥字典中（离线校验命中），"
                    "可任意伪造身份",
                    f"alg={alg_raw} secret={secret}", secret=str(secret))
                break

    # kid / jku / x5u
    feats = kid_injection_features(header)
    if feats:
        add("kid_injection", "MEDIUM",
            f"JWT kid 含注入特征（{', '.join(feats)}）：若服务端用 kid "
            "拼接文件路径/SQL/命令，存在注入或路径穿越面",
            f"kid={header.get('kid')!r} features={feats}")
    elif "kid" in header:
        add("kid_present", "LOW",
            "JWT 头含 kid 参数：需确认服务端未用其拼接路径/SQL",
            f"kid={header.get('kid')!r}")
    for field_name in ("jku", "x5u"):
        if field_name in header:
            add("jku_x5u", "MEDIUM",
                f"JWT 头含 {field_name}（远程密钥 URL）：若未严格校验"
                "来源，可被指向攻击者密钥伪造签名",
                f"{field_name}={header.get(field_name)}")

    # 时间声明
    if "exp" not in payload:
        add("no_exp", "MEDIUM",
            "JWT 缺少 exp（过期时间），token 永久有效",
            f"claims={sorted(payload.keys())}")
    else:
        exp = _numeric_claim(payload, "exp")
        if exp is None:
            add("exp_invalid", "LOW",
                "JWT exp 不是数值时间戳，服务端可能忽略过期校验",
                f"exp={payload.get('exp')!r}")
        elif exp <= now:
            add("expired", "LOW",
                "JWT 已过期（exp 在过去）；若仍被服务端接受说明未校验过期",
                f"exp={int(exp)} now={int(now)}")
        else:
            iat = _numeric_claim(payload, "iat")
            if iat is not None and exp - iat > 90 * 86400:
                add("long_lived", "LOW",
                    "JWT 有效期超过 90 天，泄露后窗口过长",
                    f"iat={int(iat)} exp={int(exp)}")
    nbf = _numeric_claim(payload, "nbf")
    if nbf is not None and nbf > now + 300:
        add("nbf_future", "LOW",
            "JWT nbf 在未来（尚未生效），若被接受说明未校验生效时间",
            f"nbf={int(nbf)} now={int(now)}")
    return findings


def _collect_tokens(scanner) -> list:
    """只从配置（cookie/header）与基线响应收集 token，不猜路径。"""
    tokens = []
    for v in list(scanner.config.cookies.values()) \
            + list(scanner.config.headers.values()):
        tokens += find_jwts(str(v))
    r = scanner.baseline(scanner.target)
    if r is not None:
        blob = " ".join(f"{k}: {v}" for k, v in r.headers.items())
        tokens += find_jwts(blob)
        tokens += find_jwts(r.text or "")
    seen, out = set(), []
    for t in tokens:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


# tag 与旧模块对齐，靠 tag 去重避免重复上报
_TAG_BY_CODE = {
    "alg_none": "jwt-none", "no_exp": "jwt-noexp",
    "weak_secret": "jwt-cracked", "kid_present": "jwt-kid",
    "kid_injection": "jwt-kid-injection",
}


def _report_jwt_findings(scanner, token: str, findings: list):
    short = token[:16] + "…"
    for f in findings:
        tag_prefix = _TAG_BY_CODE.get(f["code"], f"jwt-{f['code']}")
        scanner.add("JWT 安全", f["severity"], f["detail"],
                    evidence=f"token={short} {f['evidence']}".strip(),
                    url=scanner.target,
                    confidence="确认" if f["code"] in
                    ("alg_none", "weak_secret") else "疑似",
                    tag=f"{tag_prefix}:{short}")


class JWTStaticScanner(BaseScanner):
    """JWT 静态检测（真被动）：不发探测请求、不伪造、不在线爆破。"""
    name = "jwtstatic"
    passive = True

    def run(self):
        log("INFO", "JWT 静态检测（alg=none/弱密钥离线校验/kid/exp）...")
        tokens = _collect_tokens(self)
        if not tokens:
            log("INFO", "  未发现 JWT")
            return
        for tok in tokens:
            _report_jwt_findings(self, tok, analyze_jwt(tok))


class GraphQLJWTScanner(BaseScanner):
    """GraphQL 主动探测（内省/批量/字段建议）+ JWT 静态检测。

    POST 猜端点属主动探测，passive=False；--passive 时整模块不跑，
    JWT 部分由 JWTStaticScanner 在被动模式下覆盖。
    """
    name = "graphqljwt"
    passive = False

    def run(self):
        if getattr(self.config, "passive", False):
            return                      # 真被动双保险（框架层也会拦 POST）
        log("INFO", "GraphQL 增强检测（内省/批量/字段建议）+ JWT 静态...")
        endpoint = self._find_endpoint()
        if endpoint:
            self._check_introspection(endpoint)
            self._check_batching(endpoint)
            self._check_suggestions(endpoint)
        else:
            log("INFO", "  未发现 GraphQL 端点")
        for tok in _collect_tokens(self):
            _report_jwt_findings(self, tok, analyze_jwt(tok))

    def _find_endpoint(self):
        for path in GQL_PATHS:
            url = self.url(path)
            r = self.post(url, json=TYPENAME_QUERY)
            if r is None:
                continue
            data = parse_graphql_response(r.text or "")
            if isinstance(data, dict) \
                    and isinstance(data.get("data"), dict) \
                    and "__typename" in data["data"]:
                return url
        return None

    def _check_introspection(self, ep):
        r = self.post(ep, json=INTROSPECTION_QUERY)
        if r is not None and detect_introspection(r.text or ""):
            n = introspection_type_count(r.text or "")
            self.add("GraphQL", "MEDIUM",
                     f"GraphQL introspection 对外开放: {ep}，"
                     "可能暴露完整 API 结构",
                     evidence=f"__schema types={n}" if n else "__schema",
                     url=ep, confidence="确认",
                     tag=f"graphql-introspection:{ep}")
            log("VULN", f"[GraphQL] introspection 开放: {ep}")

    def _check_batching(self, ep):
        r = self.post(ep, json=BATCHING_PAYLOAD)
        if r is not None and detect_batching(r.text or ""):
            self.add("GraphQL", "LOW",
                     "GraphQL 支持查询批处理（array batching），"
                     "可被用于放大暴力破解/绕过限流",
                     evidence=f"批量 2 条 __typename 均返回 data @ {ep}",
                     url=ep, confidence="确认",
                     tag=f"graphql-batching:{ep}")
            log("VULN", "[GraphQL] 批量查询开启")

    def _check_suggestions(self, ep):
        r = self.post(ep, json=SUGGESTION_QUERY)
        suggestions = detect_field_suggestions(r.text or "") if r else []
        if suggestions:
            self.add("GraphQL", "MEDIUM",
                     "GraphQL 开启了字段建议（Did you mean），"
                     "即使关闭 introspection 也会泄露 schema",
                     evidence=f"建议字段: {', '.join(suggestions)} @ {ep}",
                     url=ep, confidence="确认",
                     tag=f"graphql-suggestions:{ep}")
            log("VULN", "[GraphQL] 字段建议泄露 schema")
