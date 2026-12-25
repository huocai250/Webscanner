"""
A组功能测试：资产发现 / 指纹扩充 / WAF识别 / JS敏感信息 / 目录爆破优化。
全部本地/mock：crt.sh 用注入 fetcher，端口用注入 connector + 本地
回环 socket，HTTP 用假响应。不扫任何外网真实目标。
运行: python -m pytest tests/test_feat_a.py -v  或  python tests/test_feat_a.py
"""
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.config import ScanConfig
from core.result import ScanResult
from core.scanner import ScanContext


class FakeResp:
    def __init__(self, status=200, text="", headers=None, url=""):
        self.status_code = status
        self.text = text
        self.headers = headers or {}
        self.url = url
        self.content = text.encode()


def make_ctx(target="http://example.com", **kw):
    kw.setdefault("retries", 0)
    kw.setdefault("min_severity", "low")
    cfg = ScanConfig(target=target, **kw)
    # ScanResult 门槛用 INFO 才能收 INFO 级发现
    ctx = ScanContext(cfg, ScanResult(cfg.normalized_target(),
                                      min_severity="info"))
    return cfg, ctx


# ---------------- 1. 资产发现 ----------------
def test_asset_clean_and_expand():
    from core.asset_discovery import clean_words, expand_candidates
    assert clean_words([" WWW ", "api", "api", "#note", "bad_word!", "a.b"]) == \
        ["www", "api", "a.b"]
    assert expand_candidates("example.com", ["www", "api", "www"]) == \
        ["www.example.com", "api.example.com"]
    assert expand_candidates("", ["www"]) == []


def test_crtsh_parse_filters_scope():
    from core.asset_discovery import parse_crtsh
    payload = [
        {"name_value": "api.example.com\n*.dev.example.com",
         "common_name": "www.example.com"},
        {"name_value": "evil.com\nfoo.other.com", "common_name": "example.com"},
        {"name_value": "not a host\nadmin@example.com"},
        "garbage",
        {"name_value": "API.example.com."},
    ]
    assert parse_crtsh(payload, "example.com") == [
        "api.example.com", "dev.example.com", "example.com",
        "www.example.com"]
    assert parse_crtsh(None, "example.com") == []
    assert parse_crtsh(payload, "") == []


def test_crtsh_fetch_mocked_no_network():
    from core.asset_discovery import fetch_crtsh
    seen = {}

    def fake_fetcher(url, timeout):
        seen["url"] = url
        return [{"name_value": "api.example.com"}]

    assert fetch_crtsh("example.com", fetcher=fake_fetcher) == \
        ["api.example.com"]
    assert "crt.sh" in seen["url"] and "example.com" in seen["url"]
    # 失败降级为空，不抛
    assert fetch_crtsh("example.com",
                       fetcher=lambda u, t: (_ for _ in ()).throw(OSError())) == []
    assert fetch_crtsh("not a host", fetcher=fake_fetcher) == []


def test_parse_port_spec():
    from core.asset_discovery import parse_port_spec
    assert parse_port_spec("443,80,8000-8002,80,bad,99999") == \
        [80, 443, 8000, 8001, 8002]
    assert parse_port_spec([22, "80"]) == [22, 80]
    assert parse_port_spec(None) == []
    assert len(parse_port_spec("1-65535")) <= 1025     # 范围截断防误填


def test_probe_ports_mocked_connector():
    from core.asset_discovery import probe_ports

    def connector(host, port, timeout):
        return {22: "SSH-2.0-OpenSSH\r\n", 80: ""}.get(port, False)

    assert probe_ports("127.0.0.1", [80, 22, 443], connector=connector) == \
        [(22, "SSH-2.0-OpenSSH"), (80, "")]
    # connector 抛错不影响其它端口
    def flaky(host, port, timeout):
        if port == 22:
            raise OSError("boom")
        return "ok"
    assert probe_ports("h", [22, 80], connector=flaky) == [(80, "ok")]


def test_probe_ports_local_socket():
    """本地回环真实 socket：起一个监听端口，探测应发现它。"""
    from core.asset_discovery import probe_ports
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def accept():
        try:
            conn, _ = srv.accept()
            conn.recv(64)
            conn.sendall(b"HELLO banner\r\n")
            conn.close()
        except OSError:
            pass

    t = threading.Thread(target=accept, daemon=True)
    t.start()
    try:
        # 找一个大概率关闭的相邻端口做对照（绑定后立即释放）
        tmp = socket.socket(); tmp.bind(("127.0.0.1", 0))
        closed = tmp.getsockname()[1]; tmp.close()
        result = probe_ports("127.0.0.1", [port, closed], timeout=2.0)
        assert (port, "HELLO banner") in result
        assert all(p != closed for p, _ in result)
    finally:
        srv.close()
        t.join(timeout=2)


def test_subdomain_merges_crtsh_and_dict(monkeypatch=None):
    """子域名：字典+crt.sh 合并、泛解析过滤、来源计数（全 mock）。"""
    from modules import subdomain as sub_mod
    cfg, ctx = make_ctx("http://www.example.com")
    scanner = sub_mod.SubdomainScanner(ctx)
    orig_fetch = sub_mod.asset_discovery.fetch_crtsh
    sub_mod.asset_discovery.fetch_crtsh = \
        lambda base, timeout=15.0: ["api.example.com", "secret.example.com"]
    alive = {"api.example.com": ["1.2.3.4"], "www.example.com": ["1.2.3.5"],
             "secret.example.com": ["1.2.3.6"]}
    scanner._resolve = lambda host: (host, alive[host]) if host in alive else None
    scanner._detect_wildcard = lambda base: set()
    try:
        scanner.run()
        details = " ".join(f.detail for f in ctx.result.findings)
        assert "api.example.com" in details
        assert "secret.example.com" in details     # crt.sh 独有候选被发现
        assert "www.example.com" in details        # 字典候选
    finally:
        sub_mod.asset_discovery.fetch_crtsh = orig_fetch
        ctx.close()


def test_subdomain_passive_skips_crtsh():
    from modules import subdomain as sub_mod
    cfg, ctx = make_ctx("http://example.com", passive=True)
    scanner = sub_mod.SubdomainScanner(ctx)
    called = []
    orig = sub_mod.asset_discovery.fetch_crtsh
    sub_mod.asset_discovery.fetch_crtsh = \
        lambda *a, **k: called.append(1) or []
    try:
        scanner.run()
        assert called == []                        # 被动模式不查 crt.sh
        assert ctx.result.findings == []
    finally:
        sub_mod.asset_discovery.fetch_crtsh = orig
        ctx.close()


def test_ports_custom_spec_and_unknown_port():
    from modules.ports import PortScanner
    cfg, ctx = make_ctx("http://127.0.0.1")
    cfg.port_spec = "18080,22"                     # 动态属性（无 CLI 时）
    scanner = PortScanner(ctx)
    assert scanner._target_ports() == [22, 18080]
    scanner._report("127.0.0.1", 18080, "banner-x")  # 未知端口不崩
    assert any("18080" in f.detail for f in ctx.result.findings)
    ctx.close()


# ---------------- 2. 指纹扩充 ----------------
def test_fingerprint_new_cms_and_frameworks():
    from modules.fingerprint import FINGERPRINTS, match_fingerprints
    assert len(FINGERPRINTS) >= 160
    hits = match_fingerprints(
        {"Server": "nginx/1.25.1", "Set-Cookie": "rememberMe=abc; Path=/"},
        '<meta name="generator" content="Hugo 0.120.0">'
        '<div x-data="{}">empirecms /e/data/</div>')
    names = {h[0] for h in hits}
    assert {"Nginx", "Apache Shiro", "Hugo", "EmpireCMS 帝国CMS",
            "Alpine.js"} <= names
    assert ("Hugo", "CMS", "0.120.0") in hits
    # nginx 不再误触发 Gin（旧 r"gin" 子串 bug）
    assert "Gin" not in {h[0] for h in
                         match_fingerprints({"Server": "nginx"}, "hi")}
    assert "Gin" in {h[0] for h in
                     match_fingerprints({"X-Powered-By": "Gin/1.9.1"}, "")}
    # 国内 CMS / 框架
    hits2 = match_fingerprints({}, "pbootcms ruoyi /ruoyi-ui 若依")
    assert {"PbootCMS", "RuoYi 若依"} <= {h[0] for h in hits2}


# ---------------- 3. WAF 识别 ----------------
def test_waf_identify_pure():
    from modules.waf import identify_waf, looks_blocked
    hits = identify_waf({"CF-Ray": "abc", "Set-Cookie": "__cf_bm=x"}, "")
    assert hits[0][0] == "Cloudflare" and hits[0][1] >= 3
    hits = identify_waf({}, "您的请求已被拦截，云锁提醒")
    assert any(h[0] == "云锁 Yunsuo" for h in hits)
    assert identify_waf({"Server": "nginx"}, "hello") == []
    assert looks_blocked(403, "Access Denied", 200, "home")
    assert not looks_blocked(403, "forbidden", 403, "forbidden")
    assert not looks_blocked(200, "home", 200, "home")


def test_waf_scanner_probe_blocked():
    from modules.waf import WAFScanner
    assert WAFScanner.passive is False
    cfg, ctx = make_ctx("http://example.com")
    scanner = WAFScanner(ctx)
    scanner.baseline = lambda url=None: FakeResp(
        200, "<html>home</html>", {"Server": "cloudflare", "CF-Ray": "x"})
    calls = []
    def fake_get(url, **kw):
        calls.append(url)
        return FakeResp(403, "Attention Required! Cloudflare Ray ID: 123",
                        {"CF-Ray": "y"})
    scanner.get = fake_get
    try:
        scanner.run()
        assert len(calls) == 1                     # 首个探针被拦即停
        assert any("Cloudflare" in f.detail for f in ctx.result.findings)
        assert any(fp["name"] == "Cloudflare" and fp["category"] == "WAF"
                   for fp in ctx.fingerprints)
    finally:
        ctx.close()


def test_waf_passive_no_probe():
    from modules.waf import WAFScanner
    cfg, ctx = make_ctx("http://example.com", passive=True)
    scanner = WAFScanner(ctx)
    scanner.baseline = lambda url=None: FakeResp(
        200, "home", {"CF-Ray": "x"})
    scanner.get = lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("被动模式不应发特征请求"))
    try:
        scanner.run()                              # 只走基线指纹
        assert any("Cloudflare" in f.detail for f in ctx.result.findings)
    finally:
        ctx.close()


def test_waf_registered():
    from core import registry
    assert registry.missing_meta() == ([], [])
    assert registry.get("waf") is not None
    assert registry.display_name("waf") == "WAF识别"


# ---------------- 4. JS 敏感信息 ----------------
def test_js_scan_secrets_and_placeholders():
    from modules.jssecrets import scan_js_text
    js = ('const k="' + "LTAI5t" + "AbCdEf" + "Gh1234" + "5678" + '";'
          'const o="' + "sk-pro" + "j-abcd" + "efghij" + "klmnop" + "qrstuv" + "wxyz01" + "234567" + "89ABCD" + '";'
          'const p={api_key:"your_api_key_here_123456",'
          'client_secret:"xK9f2mQ7pL4wR8tY3nB6vC1z",'
          'access_token: process.env.TOKEN};'
          'const ip="http://192.168.1.10:8080/internal";')
    hits = scan_js_text(js)
    names = {h["name"] for h in hits}
    assert "阿里云 AccessKey" in names
    assert "OpenAI Key" in names
    assert "硬编码密钥(client_secret)" in names
    assert "内网地址" in names
    # 占位符不报、证据脱敏不含完整密钥
    assert not any("your_api" in h["evidence"] for h in hits)
    assert all("xK9f2mQ7pL4wR8tY3nB6vC1z" not in h["evidence"] for h in hits)


def test_js_endpoints_and_chunks():
    from modules.jssecrets import extract_chunk_urls, extract_endpoints
    js = ('fetch("/api/admin/users/${id}"); axios.post("/api/login",{});'
          'const ws=new WebSocket("wss://example.com/ws/chat");'
          'import("./chunk-vendor.js");'
          '//# sourceMappingURL=app.js.map')
    eps = extract_endpoints(js)
    assert "/api/admin/users/{param}" in eps
    assert "/api/login" in eps
    assert "wss://example.com/ws/chat" in eps
    assert eps[0] == "/api/admin/users/{param}"     # 敏感端点优先
    chunks = extract_chunk_urls(js, "http://h/static/app.js")
    assert "http://h/static/app.js.map" in chunks
    assert "http://h/static/chunk-vendor.js" in chunks


def test_js_inline_and_external():
    from modules.jssecrets import JSSecretScanner
    cfg, ctx = make_ctx("http://example.com")
    scanner = JSSecretScanner(ctx)
    html = ('<script>const cfg={client_secret:"xK9f2mQ7pL4wR8tY3nB6vC1z",'
            'debug:true,version:"1.0.0"};</script>'
            '<script src="/static/app.js"></script>'
            '<script src="https://cdn.other.com/lib.js"></script>')
    scanner.baseline = lambda url=None: FakeResp(
        200, html, {}, url="http://example.com/")
    scanner.get = lambda url, **kw: FakeResp(
        200, 'fetch("/api/internal/config")', {}, url=url)
    try:
        scanner.run()
        details = " ".join(f.detail for f in ctx.result.findings)
        assert "client_secret" in details          # 内联脚本被扫
        evidence = " ".join(f.evidence for f in ctx.result.findings)
        assert "/api/internal/config" in evidence  # 外部 JS 端点
        assert "cdn.other.com" not in evidence     # 跨源 JS 不抓
    finally:
        ctx.close()


# ---------------- 5. 目录爆破优化 ----------------
def test_dirbust_tiers():
    from modules.dirbust import WORDLIST_TIERS, select_wordlist
    assert len(WORDLIST_TIERS["quick"]) < len(WORDLIST_TIERS["standard"]) \
        < len(WORDLIST_TIERS["deep"])
    assert select_wordlist("bogus") == select_wordlist("standard")
    merged = select_wordlist("quick", ["admin", "custom-x"])
    assert merged.count("admin") == 1 and "custom-x" in merged
    # deep 含扩展名变体
    assert "config.php.bak" in WORDLIST_TIERS["deep"] or \
        "backup.zip" in WORDLIST_TIERS["deep"]


def test_dirbust_soft404_match():
    from modules.dirbust import soft404_match
    calib = {"statuses": {200},
             "samples": ["<title>Not Found</title> page missing 12345"],
             "locations": {"/login"}}
    assert soft404_match(200, "<title>Not Found</title> page missing 99999",
                         "", calib)
    assert not soft404_match(200, "real admin panel, welcome back", "", calib)
    assert soft404_match(302, "", "/login", calib)       # 兜底重定向
    assert not soft404_match(302, "", "/admin/", calib)  # 真目录跳转
    assert not soft404_match(404, "nope", "", calib)


def test_dirbust_calibrate_and_filter():
    """软404站点：随机路径与字典路径同文案 200 -> 全部过滤；
    真实路径文案不同 -> 保留。"""
    from modules.dirbust import DirBuster
    cfg, ctx = make_ctx("http://example.com")
    cfg.dirbust_level = "quick"
    cfg.dirbust_depth = 1
    scanner = DirBuster(ctx)
    soft = "<title>Not Found</title> sorry page missing"
    def fake_get(url, **kw):
        if url.endswith("/admin"):
            return FakeResp(200, "<title>Admin</title> control panel users")
        return FakeResp(200, soft)
    scanner.get = fake_get
    scanner.calibrate_soft404 = lambda: None
    try:
        scanner.run()
        details = [f.detail for f in ctx.result.findings]
        assert any("admin" in d for d in details)
        assert len(details) == 1                   # 其余软404被过滤
    finally:
        ctx.close()


def test_dirbust_recursion_control():
    """递归：发现 /admin 目录后进 quick 字典探 /admin/login；
    depth=1 时不递归。"""
    from modules.dirbust import DirBuster
    for depth, expect_sub in ((2, True), (1, False)):
        cfg, ctx = make_ctx("http://example.com")
        cfg.dirbust_level = "quick"
        cfg.dirbust_depth = depth
        scanner = DirBuster(ctx)
        scanner.wordlist = ["admin"]   # 根字典不含 admin/login，靠递归发现
        def fake_get(url, **kw):
            if url.endswith("/admin"):
                return FakeResp(301, "", {"Location": "/admin/"})
            if url.endswith("/admin/login"):
                return FakeResp(200, "login page form")
            return FakeResp(404, "not found")
        scanner.get = fake_get
        scanner.calibrate_soft404 = lambda: None
        try:
            scanner.run()
            details = " ".join(f.detail for f in ctx.result.findings)
            assert ("admin/login" in details) is expect_sub, (depth, details)
        finally:
            ctx.close()


def test_dirbust_passive_guard():
    from modules.dirbust import DirBuster
    cfg, ctx = make_ctx("http://example.com", passive=True)
    scanner = DirBuster(ctx)
    scanner.get = lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("被动模式不应枚举目录"))
    try:
        scanner.run()
        assert ctx.result.findings == []
    finally:
        ctx.close()


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in fns:
        try:
            fn(); passed += 1
            print(f"  PASS  {fn.__name__}")
        except Exception as e:
            import traceback; traceback.print_exc()
            print(f"  FAIL  {fn.__name__}: {type(e).__name__}: {e}")
    print(f"\n{passed}/{len(fns)} 通过")
    sys.exit(0 if passed == len(fns) else 1)
