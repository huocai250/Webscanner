"""
B 组功能测试（本地靶场 / mock，不外联）
6 API 测参（apispec 导入+逐接口测参） 7 越权双账号+IDOR 邻位
8 字典管理 9 参数污染形态对比 10 HTTP 走私 CL.TE/TE.CL 时序探测

运行: python -m pytest tests/test_feat_b.py -v
"""
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.config import ScanConfig
from core.result import ScanResult
from core.scanner import ScanContext


# --------------------------------------------------------------------
# 本地靶场
# --------------------------------------------------------------------
SPEC = {
    "openapi": "3.0.0",
    "servers": [{"url": "/api/{ver}", "variables": {"ver": {"default": "v1"}}}],
    "security": [{"apiKey": []}],
    "components": {"securitySchemes": {"apiKey": {"type": "apiKey",
                                                  "name": "X-Key", "in": "header"}}},
    "paths": {
        "/search": {"get": {
            "summary": "搜索",
            "parameters": [{"name": "q", "in": "query", "required": True,
                            "schema": {"type": "string"}}],
            "responses": {"200": {}}}},
        "/item": {"get": {
            "parameters": [{"name": "id", "in": "query", "required": True,
                            "schema": {"type": "integer"}}],
            "responses": {"200": {}}}},
        "/orders": {"post": {
            "requestBody": {"content": {"application/json": {"schema": {
                "type": "object",
                "properties": {"title": {"type": "string"},
                               "count": {"type": "integer"},
                               "addr": {"type": "object", "properties": {
                                   "city": {"type": "string"}}}}}}}},
            "responses": {"201": {}}}},
    },
}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _cookie(self):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == "session":
                    return v
        return ""

    def do_GET(self):
        parsed = urlparse(self.path)
        path, pairs = parsed.path, parse_qsl(parsed.query, keep_blank_values=True)
        query = {}
        for k, v in pairs:
            query.setdefault(k, []).append(v)
        who = self._cookie()

        if path == "/openapi.json":
            return self._send(200, json.dumps(SPEC))
        if path == "/api/v1/search":
            q = query.get("q", [""])[0]
            return self._send(200, f"<html><body>结果: {q} {'填充文本' * 20}</body></html>",
                              "text/html")
        if path == "/api/v1/item":
            raw = query.get("id", [""])[0]
            if not raw.isdigit():
                return self._send(500, "Traceback (most recent call last): "
                                       "ValueError: invalid literal")
            return self._send(200, json.dumps({"id": int(raw), "name": "item"}))
        if path == "/api/orders":
            if who not in ("A", "B"):
                return self._send(401, json.dumps({"error": "login required"}))
            oid = query.get("id", ["1001"])[0]
            owners = {"1001": ("buyer-b@example.com", "B 的订单详情" * 12),
                      "1002": ("victim@example.com", "他人订单详情" * 12)}
            email, desc = owners.get(oid, ("nobody@example.com", "空" * 40))
            return self._send(200, json.dumps(
                {"id": int(oid), "email": email, "desc": desc},
                ensure_ascii=False))
        if path == "/api/profile":
            if who not in ("A", "B"):
                return self._send(401, json.dumps({"error": "login required"}))
            email = "alice@example.com" if who == "A" else "bob@example.com"
            return self._send(200, json.dumps(
                {"email": email, "bio": (who * 60)}, ensure_ascii=False))
        if path == "/echo":
            # 后端取首值；数组记法全取拼接（形态间解析不一致）
            if "q[]" in query:
                value = " ".join(query["q[]"])
            else:
                value = query.get("q", [""])[0]
            return self._send(200, f"<html>echo={value}</html>", "text/html")
        if path == "/public":
            return self._send(200, "<html>公开页面" + "内容" * 40 + "</html>",
                              "text/html")
        return self._send(404, "not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "ignore") if length else ""
        if urlparse(self.path).path == "/form":
            pairs = parse_qsl(body, keep_blank_values=True)
            value = next((v for k, v in pairs if k == "q"), "")
            return self._send(200, f"<html>form={value}</html>", "text/html")
        return self._send(404, "not found", "text/plain")


def _serve():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def _ctx(target, **kwargs):
    kwargs.setdefault("threads", 4)
    kwargs.setdefault("timeout", 5)
    cfg = ScanConfig(target=target, **kwargs)
    result = ScanResult(target)
    return cfg, result, ScanContext(cfg, result)


def _details(result):
    return [f.detail for f in result.findings]


# --------------------------------------------------------------------
# 6 API 测参
# --------------------------------------------------------------------
def test_apispec_parse_typed_params_and_body():
    from modules.apispec import build_example_body, parse_spec, sample_value
    eps = parse_spec(SPEC)
    assert len(eps) == 3
    search = next(e for e in eps if e["path"] == "/search")
    assert search["base"] == "/api/v1"               # servers 变量已替换
    assert search["params"]["q"] == "1"
    assert search["param_details"][0]["required"] is True
    item = next(e for e in eps if e["path"] == "/item")
    assert item["params"]["id"] == "1"               # integer 样本
    orders = next(e for e in eps if e["method"] == "POST")
    assert orders["body_example"]["count"] == 1
    assert orders["body_example"]["addr"]["city"] == "wvs"
    assert orders["content_types"] == ["application/json"]
    assert sample_value({}, {"type": "string", "format": "email"}) == "wvs@example.com"
    assert sample_value({}, {"enum": ["a", "b"]}) == "a"
    assert build_example_body({}, {"type": "array",
                                   "items": {"type": "integer"}}) == [1]


def test_apispec_import_file_and_param_probes(tmp_path=None):
    import tempfile
    from modules.apispec import APISpecScanner
    server, base = _serve()
    try:
        spec_path = os.path.join(tempfile.mkdtemp(), "spec.json")
        with open(spec_path, "w", encoding="utf-8") as f:
            json.dump(SPEC, f)
        cfg, result, ctx = _ctx(base, api_spec_file=spec_path)
        APISpecScanner(ctx).run()
        details = _details(result)
        # 逐接口测参：q 反射进 HTML、id 类型错误 500 堆栈、q 必填省略仍 200
        assert any("参数反射" in d and "q" in d for d in details), details
        assert any("类型校验缺失" in d and "id" in d for d in details), details
        assert any("必填参数未强制校验" in d for d in details), details
        # 注入点已按类型样本注册
        assert any(ip["params"].get("id") == "1"
                   for ip in ctx.injection_points)
        assert any("/api/v1/search" in u for u in ctx.discovered_urls)
        ctx.close()
    finally:
        server.shutdown()


def test_apispec_passive_skips():
    from modules.apispec import APISpecScanner
    cfg, result, ctx = _ctx("http://127.0.0.1:9", passive=True)
    APISpecScanner(ctx).run()
    assert result.request_count == 0 and not result.findings
    ctx.close()


# --------------------------------------------------------------------
# 7 越权双账号 + IDOR
# --------------------------------------------------------------------
def test_authz_id_slots_pure():
    from modules.authz import extract_id_slots, mutate_url_id
    url = "http://h/api/orders/1001?user_id=5&q=abc"
    slots = extract_id_slots(url)
    assert ("path", 3, "1001", "1002") in slots
    assert ("query", "user_id", "5", "6") in slots
    assert mutate_url_id(url, slots[0]).endswith("/1002?user_id=5&q=abc")
    assert extract_id_slots("http://h/search?q=hello") == []


def test_authz_dual_account_and_idor():
    from modules.authz import AuthzScanner
    server, base = _serve()
    try:
        cfg, result, ctx = _ctx(base, auth_a="session=A", auth_b="session=B")
        ctx.add_discovered_url(base + "/api/orders?id=1001")
        ctx.add_discovered_url(base + "/api/profile")
        ctx.add_discovered_url(base + "/public")
        AuthzScanner(ctx).run()
        details = _details(result)
        # B 改 id=1002 读到他人订单、匿名 401 -> 疑似 IDOR
        assert any("IDOR" in d for d in details), details
        # profile 各看各的、public 公开页：不应报越权
        assert not any("profile" in d for d in details), details
        assert not any("public" in d for d in details), details
        ctx.close()
    finally:
        server.shutdown()


def test_authz_same_creds_and_passive_skip():
    from modules.authz import AuthzScanner
    cfg, result, ctx = _ctx("http://127.0.0.1:9",
                            auth_a="session=A", auth_b="session=A")
    AuthzScanner(ctx).run()
    assert result.request_count == 0
    ctx.close()
    cfg, result, ctx = _ctx("http://127.0.0.1:9", passive=True,
                            auth_a="session=A", auth_b="session=B")
    AuthzScanner(ctx).run()
    assert result.request_count == 0
    ctx.close()


# --------------------------------------------------------------------
# 8 字典管理
# --------------------------------------------------------------------
def test_dict_manager_import_merge_verify(tmp_path=None):
    import tempfile
    from utils import dict_manager as dm
    td = tempfile.mkdtemp()
    src = os.path.join(td, "in.txt")
    with open(src, "w", encoding="utf-8") as f:
        f.write("# 注释\nadmin\n/admin\nadmin\nhttps://evil.example/x\n"
                "../etc/passwd\nlogin\n\n")
    dest = os.path.join(td, "dirs.txt")
    stats = dm.import_dict(src, dest, kind="dirs")
    assert dm.load_dict(dest, "dirs") == ["admin", "login"]
    assert stats["parse"]["invalid"] == 2        # 绝对 URL + 穿越段
    # Windows 反斜杠穿越同样拒绝
    assert dm.normalize_entry("dirs", r"..\etc\passwd") is None
    assert dm.normalize_entry("dirs", r"a\..\..\b") is None
    assert stats["parse"]["duplicate"] == 2
    ok, detail = dm.verify_dict(dest)
    assert ok and detail["count"] == 2
    # 篡改后校验失败
    with open(dest, "a", encoding="utf-8") as f:
        f.write("extra\n")
    assert dm.verify_dict(dest)[0] is False
    # merge 保序去重 + 密码保留内部空格
    assert dm.merge_entries(["a", "b"], ["b", "c"]) == ["a", "b", "c"]
    entries, _ = dm.parse_lines("pass word\n123456\n", "passwords")
    assert entries == ["pass word", "123456"]
    # update 本地源（不联网）
    upd = dm.update_dict(dest, src, kind="dirs", mode="replace")
    assert upd["after"] == 2
    # update URL 走注入 opener（测试不真联网）
    upd = dm.update_dict(dest, "https://dicts.example/dirs.txt", kind="dirs",
                         opener=lambda url: "panel\nadmin\n")
    assert "panel" in dm.load_dict(dest, "dirs")


def test_dict_manager_builtin_and_init(tmp_path=None):
    import tempfile
    from utils import dict_manager as dm
    assert "admin" in dm.builtin_entries("dirs")
    assert "123456" in dm.builtin_entries("passwords")
    assert "root" in dm.builtin_entries("users")
    assert all(":" in e for e in dm.builtin_entries("creds"))
    td = tempfile.mkdtemp()
    manifests = dm.init_dicts(td)
    assert set(manifests) == {"passwords", "users", "dirs",
                              "subdomains", "creds"}
    for kind in manifests:
        assert dm.verify_dict(os.path.join(td, f"{kind}.txt"))[0]
    # dirbust 加载走 dict_manager（保序合并）
    from modules.dirbust import BUILTIN_WORDLIST, DirBuster
    cfg, result, ctx = _ctx("http://127.0.0.1:9", dict_dir=td)
    wordlist = DirBuster(ctx).wordlist
    assert wordlist[:len(BUILTIN_WORDLIST)] == list(BUILTIN_WORDLIST)
    ctx.close()


# --------------------------------------------------------------------
# 9 参数污染
# --------------------------------------------------------------------
def test_hpp_pure_helpers():
    from modules.hpp import build_dup_url, classify_behavior
    assert classify_behavior("x wvsHPPaaa y") == "first"
    assert classify_behavior("x wvsHPPbbb y") == "last"
    assert classify_behavior("wvsHPPaaa,wvsHPPbbb") == "concat"
    assert classify_behavior("wvsHPPaaa ... wvsHPPbbb") == "both"
    assert classify_behavior("nothing") == "none"
    url = build_dup_url("http://h/echo?a=1", {"a": "1", "q": "x"}, "q", "dup")
    assert "q=wvsHPPaaa&q=wvsHPPbbb" in url and "a=1" in url
    enc = build_dup_url("http://h/echo", {"q": "x"}, "q", "encoded")
    assert "%71=wvsHPPbbb" in enc


def test_hpp_variants_against_mock():
    from modules.hpp import HTTPParamPollutionScanner
    server, base = _serve()
    try:
        cfg, result, ctx = _ctx(base)
        ctx.add_injection_point(base + "/echo", "GET", {"q": "x"}, "url")
        HTTPParamPollutionScanner(ctx).run()
        details = _details(result)
        assert any("参数 'q'" in d for d in details), details
        finding = next(f for f in result.findings if "参数 'q'" in f.detail)
        assert finding.category == "参数污染"
        assert "array=" in finding.evidence
        ctx.close()
    finally:
        server.shutdown()


def test_hpp_no_exploit_skips_post_and_passive():
    from modules.hpp import HTTPParamPollutionScanner
    server, base = _serve()
    try:
        cfg, result, ctx = _ctx(base, exploit=False)
        ctx.add_injection_point(base + "/form", "POST", {"q": "x"}, "form")
        HTTPParamPollutionScanner(ctx).run()
        assert result.request_count == 0        # no-exploit 不发 POST
        ctx.close()
        cfg, result, ctx = _ctx(base, passive=True)
        ctx.add_injection_point(base + "/echo", "GET", {"q": "x"}, "url")
        HTTPParamPollutionScanner(ctx).run()
        assert result.request_count == 0
        ctx.close()
    finally:
        server.shutdown()


# --------------------------------------------------------------------
# 10 HTTP 走私时序探测
# --------------------------------------------------------------------
def test_httpsmuggle_pure():
    from modules.httpsmuggle import build_baseline, build_probe, classify_timing
    for kind in ("CL.TE", "TE.CL"):
        payload = build_probe(kind, "127.0.0.1", "/")
        assert payload.count(b"HTTP/") == 1      # 无嵌入的第二请求
        assert b"Content-Length:" in payload
        assert b"Transfer-Encoding: chunked" in payload
    assert b"Transfer-Encoding" not in build_baseline("cl", "h", "/")
    assert classify_timing(0.1, 3.0, abs_threshold=2.0) is True
    assert classify_timing(0.1, 0.4, abs_threshold=2.0) is False
    assert classify_timing(5.0, 7.5, abs_threshold=2.0) is False  # 倍率不足


class _RawServer:
    """原始 socket mock：ambiguous=True 时对 CL+TE 双头请求延迟响应。"""

    def __init__(self, ambiguous, delay=0.8):
        self.ambiguous, self.delay = ambiguous, delay
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(2)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            conn.settimeout(0.05)
            try:
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                pass
            head = data.split(b"\r\n\r\n", 1)[0].lower()
            if self.ambiguous and b"content-length:" in head \
                    and b"transfer-encoding:" in head:
                time.sleep(self.delay)           # 模拟一端等待剩余字节
            body = b"ok"
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                         b"Connection: close\r\n\r\n" + body)
        except OSError:
            pass
        finally:
            conn.close()

    def close(self):
        self._stop = True
        self.sock.close()


def test_httpsmuggle_timing_detection():
    from modules.httpsmuggle import HTTPSmuggleScanner
    server = _RawServer(ambiguous=True, delay=0.8)
    try:
        cfg, result, ctx = _ctx(f"http://127.0.0.1:{server.port}",
                                smuggle_wait=2.0, smuggle_threshold=0.3)
        HTTPSmuggleScanner(ctx).run()
        details = _details(result)
        assert any("CL.TE" in d for d in details), details
        assert any("TE.CL" in d for d in details), details
        assert all(f.category == "HTTP 请求走私" for f in result.findings)
        ctx.close()
    finally:
        server.close()


def test_httpsmuggle_normal_server_and_guards():
    from modules.httpsmuggle import HTTPSmuggleScanner
    server = _RawServer(ambiguous=False)
    try:
        cfg, result, ctx = _ctx(f"http://127.0.0.1:{server.port}",
                                smuggle_wait=2.0, smuggle_threshold=0.3)
        HTTPSmuggleScanner(ctx).run()
        assert not result.findings               # 正常服务器不误报
        ctx.close()
    finally:
        server.close()
    # passive / 代理配置时不发裸 socket
    for kwargs in ({"passive": True}, {"proxy": "http://127.0.0.1:8080"}):
        cfg, result, ctx = _ctx("http://127.0.0.1:9", **kwargs)
        HTTPSmuggleScanner(ctx).run()
        assert result.request_count == 0 and not result.findings
        ctx.close()


def test_httpsmuggle_registered():
    from core import registry
    assert registry.get("httpsmuggle") is not None
    assert registry.missing_meta() == ([], [])
    assert registry.display_name("httpsmuggle")
