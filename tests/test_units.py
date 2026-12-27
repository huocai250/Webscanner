"""
纯函数单元测试（无需网络）
运行:  cd webscanner && python -m pytest tests/ -v
       或  python tests/test_units.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.http import (extract_forms, extract_links, url_params,
                        strip_query, build_url, parse_cookies)
from core.config import ScanConfig
from core.result import ScanResult


# ---------------- utils.http ----------------
def test_parse_cookies():
    assert parse_cookies("a=1; b=2") == {"a": "1", "b": "2"}
    assert parse_cookies("") == {}
    assert parse_cookies("x=y=z") == {"x": "y=z"}


def test_url_params():
    assert url_params("http://h/p?a=1&b=2") == {"a": "1", "b": "2"}
    assert url_params("http://h/p") == {}
    assert url_params("http://h/p?flag=") == {"flag": ""}


def test_strip_and_build():
    assert strip_query("http://h/p?a=1") == "http://h/p"
    out = build_url("http://h/p?a=1", {"a": "2", "b": "3"})
    assert url_params(out) == {"a": "2", "b": "3"}
    assert out.startswith("http://h/p?")


def test_extract_links_same_host_only():
    html = ('<a href="/a">x</a><a href="http://other.com/b">y</a>'
            '<a href="http://h/c">z</a><a href="javascript:void(0)">j</a>')
    links = extract_links(html, "http://h/")
    assert "http://h/a" in links
    assert "http://h/c" in links
    assert all("other.com" not in l for l in links)
    assert all("javascript" not in l for l in links)


def test_extract_forms():
    html = ('<form method="post" action="/login">'
            '<input name="user" value="admin"><input name="pw"></form>')
    forms = extract_forms(html, "http://h/")
    assert len(forms) == 1
    assert forms[0]["method"] == "POST"
    assert forms[0]["action"] == "http://h/login"
    assert "user" in forms[0]["inputs"] and "pw" in forms[0]["inputs"]


# ---------------- core.config (scope) ----------------
def test_scope_default_locks_host():
    c = ScanConfig(target="http://app.example.com")
    assert c.in_scope("http://app.example.com/x")
    assert not c.in_scope("http://api.example.com/x")   # 子域默认不在范围
    assert not c.in_scope("http://evil.com")


def test_scope_suffix_match():
    c = ScanConfig(target="http://app.example.com", scope=["example.com"])
    assert c.in_scope("http://api.example.com")
    assert c.in_scope("http://example.com")
    assert not c.in_scope("http://evilexample.com")     # 不能被后缀误匹配
    assert not c.in_scope("http://evil.com")


def test_normalized_target():
    assert ScanConfig(target="example.com").normalized_target() == "http://example.com"
    assert ScanConfig(target="https://x").normalized_target() == "https://x"


# ---------------- core.result (dedup + scoring) ----------------
def test_result_dedup():
    r = ScanResult("t")
    assert r.add("XSS", "HIGH", "same", url="u") is True
    assert r.add("XSS", "HIGH", "same", url="u") is False   # 重复被忽略
    assert len(r.findings) == 1


def test_risk_score_and_grade():
    r = ScanResult("t")
    assert r.risk_score() == 0 and r.risk_grade() == "良好"
    r.add("SQL 注入", "CRITICAL", "x", confidence="确认")
    r.add("XSS", "HIGH", "y", confidence="确认")
    assert r.risk_score() == 25 + 12 == 37
    assert r.risk_grade() == "高危"
    # 同一类别重复叠加被 PER_CATEGORY_CAP 限制，避免单个模块刷爆总分
    for i in range(20):
        r.add("SQL 注入", "CRITICAL", f"重复{i}", confidence="确认")
    assert r.risk_score() == 30 + 12
    # 总分封顶 100
    for i in range(10):
        r.add(f"虚构类别{i}", "CRITICAL", f"c{i}", confidence="确认")
    assert r.risk_score() == 100
    assert r.risk_grade() == "严重"


def test_summary_counts():
    r = ScanResult("t")
    r.add("a", "HIGH", "1"); r.add("b", "HIGH", "2"); r.add("c", "LOW", "3")
    s = r.summary()
    assert s["HIGH"] == 2 and s["LOW"] == 1 and s["CRITICAL"] == 0


# ---------------- v8: 作用域 ----------------
def test_in_scope_locks_host():
    cfg = ScanConfig(target="http://example.com")
    assert cfg.in_scope("http://example.com/a") is True
    # 默认锁定目标主机本身（不含其子域），但不允许其它主机
    assert cfg.in_scope("http://evil.com") is False
    assert cfg.in_scope("http://example.com.evil.com") is False
    assert cfg.in_scope("http://sub.example.com") is False


def test_in_scope_suffix():
    cfg = ScanConfig(target="http://example.com", scope=["example.com"])
    assert cfg.in_scope("http://sub.example.com") is True
    assert cfg.in_scope("http://example.com") is True
    assert cfg.in_scope("http://notexample.com") is False


# ---------------- v8: 配置文件 ----------------
def test_configfile_parsing(tmp_path=None):
    import tempfile
    from core.configfile import load_config_file
    content = ("[scanner]\nthreads = 20\ntimeout = 5\npassive = true\n"
               "canary = my.oob.test\nskip = subdomain, ports\n")
    p = tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False, encoding="utf-8")
    p.write(content); p.close()
    cfg = load_config_file(p.name)
    assert cfg["threads"] == 20
    assert cfg["timeout"] == 5.0
    assert cfg["passive"] is True
    assert cfg["canary"] == "my.oob.test"
    assert cfg["skip"] == {"subdomain", "ports"}


# ---------------- v8: JWT 解码 ----------------
def test_jwt_regex_and_decode():
    from modules.jwt_check import JWT_RE, _b64d
    import json
    tok = ("eyJhbGciOiJub25lIn0."
           "eyJ1c2VyIjoiYm9iIiwiaXNfYWRtaW4iOnRydWV9.")
    found = JWT_RE.findall("cookie=" + tok + "; other=1")
    assert tok in found
    header = json.loads(_b64d(tok.split(".")[0]))
    payload = json.loads(_b64d(tok.split(".")[1]))
    assert header["alg"] == "none"
    assert payload["is_admin"] is True


# ---------------- v8: 指纹版本提取 ----------------
def test_fingerprint_version():
    from modules.fingerprint import Fingerprinter
    hdrs = {"x-powered-by": "PHP/7.4.3", "server": "nginx/1.18.0"}
    # PHP 版本来自 x-powered-by，不应被 CMS generator 污染
    assert Fingerprinter._version_for("PHP", "语言", hdrs, "WordPress 5.8") == "7.4.3"
    assert Fingerprinter._version_for("Nginx", "服务器", hdrs, "") == "1.18.0"
    # CMS 才用 generator
    assert Fingerprinter._version_for("WordPress", "CMS", hdrs, "WordPress 5.8") == "5.8"


# ---------------- v9: 模板引擎 ----------------
def test_template_matcher():
    from core.template_engine import TemplateRunner

    class FakeResp:
        def __init__(self, status, text, headers=None):
            self.status_code = status
            self.text = text
            self.headers = headers or {}
    tr = TemplateRunner(None, [])
    # status matcher
    assert tr._match({"type": "status", "status": [200]}, FakeResp(200, "")) is True
    assert tr._match({"type": "status", "status": [200]}, FakeResp(404, "")) is False
    # word matcher (and/or)
    r = FakeResp(200, "hello world foo")
    assert tr._match({"type": "word", "words": ["hello", "foo"],
                      "condition": "and"}, r) is True
    assert tr._match({"type": "word", "words": ["hello", "zzz"],
                      "condition": "and"}, r) is False
    assert tr._match({"type": "word", "words": ["hello", "zzz"],
                      "condition": "or"}, r) is True
    # regex + negative
    assert tr._match({"type": "regex", "regex": ["h.llo"]}, r) is True
    assert tr._match({"type": "regex", "regex": ["zzz"], "negative": True}, r) is True
    # header matcher
    r2 = FakeResp(200, "", {"X-Powered-By": "PHP"})
    assert tr._match({"type": "header", "headers": ["x-powered-by"]}, r2) is True


def test_template_eval_condition():
    from core.template_engine import TemplateRunner

    class FakeResp:
        status_code = 200
        text = "swagger openapi"
        headers = {}
    tr = TemplateRunner(None, [])
    ms = [{"type": "status", "status": [200]},
          {"type": "word", "words": ["swagger"]}]
    assert tr._eval(ms, "and", FakeResp()) is True
    ms2 = [{"type": "status", "status": [500]},
           {"type": "word", "words": ["swagger"]}]
    assert tr._eval(ms2, "and", FakeResp()) is False
    assert tr._eval(ms2, "or", FakeResp()) is True


# ---------------- v9: 敏感路径库 ----------------
def test_exposures_dedup_and_size():
    from core.data.exposures import EXPOSURES
    # 去重：路径唯一
    paths = [p for p, _, _ in EXPOSURES]
    assert len(paths) == len(set(paths))
    # 规模足够（构成 1000+ 检测点的主体之一）
    assert len(EXPOSURES) > 300


# ---------------- v9: SSRF 汇聚点判定 ----------------
def test_ssrf_looks_url():
    from modules.ssrf import _looks_url, SSRF_PARAM_NAMES
    assert _looks_url("http://a.com/x") is True
    assert _looks_url("//evil.com") is True
    assert _looks_url("example.com/path") is True
    assert _looks_url("123") is False
    assert _looks_url("hello") is False
    assert "url" in SSRF_PARAM_NAMES and "id" not in SSRF_PARAM_NAMES


# ---------------- v9: 版本比较 ----------------
def test_cve_version_compare():
    from modules.cve_version import _cmp, _lt
    assert _cmp("1.18.0", "1.21.0") < 0
    assert _cmp("1.21.0", "1.18.0") > 0
    assert _cmp("2.4.51", "2.4.51") == 0
    assert _lt("1.18.0", "1.21.0") is True
    assert _lt("2.0", "1.9") is False


# ---------------- v9: 检测规则总量 ----------------
def test_total_checks_over_1000():
    from core.engine import total_checks
    assert total_checks() > 1000


# ---------------- v10: 反序列化特征识别 ----------------
def test_deserial_detectors():
    import base64
    from modules.deserial import (_java_b64, _php_serialized, _python_pickle,
                                   _ruby_marshal, _dotnet_viewstate)
    # Java 序列化 magic 0xAC 0xED -> base64 "rO0AB"
    assert _java_b64("rO0ABXNyABc") is True
    assert _java_b64("hello") is False
    # PHP 序列化对象/数组
    assert _php_serialized('O:8:"stdClass":1:{s:1:"a";i:1;}') is True
    assert _php_serialized('a:2:{i:0;s:1:"x";}') is True
    assert _php_serialized('{"json":"obj"}') is False   # 不误判 JSON
    assert _php_serialized('hello world') is False
    # Python pickle protocol magic
    assert _python_pickle(base64.b64encode(b"\x80\x04testing").decode()) is True
    assert _python_pickle(base64.b64encode(b"not pickle").decode()) is False
    # Ruby Marshal magic \x04\x08
    assert _ruby_marshal(base64.b64encode(b"\x04\x08abc").decode()) is True
    # .NET ViewState
    assert _dotnet_viewstate("/wEPDwUKLT") is True
    assert _dotnet_viewstate("random") is False


# ---------------- v10: SSI 命中计数 ----------------
def test_ssi_hits():
    from modules.ssi import _hits
    body = "DOCUMENT_ROOT=/var/www SERVER_SOFTWARE=nginx REQUEST_METHOD=GET"
    signs = ["DOCUMENT_ROOT", "SERVER_SOFTWARE", "REQUEST_METHOD", "GATEWAY_INTERFACE"]
    assert _hits(body, signs) == 3   # 需 >=2 才判定，此处 3
    assert _hits("just a colon: and year 2024", signs) == 0   # 不再被冒号/年份误判


# ---------------- v10: 注入模块签名齐备 ----------------
def test_injection_modules_loaded():
    from modules.nosqli import ERROR_SIGNS, BOOL_PAIRS
    from modules.ldap_xpath import LDAP_ERRORS, XPATH_ERRORS
    from modules.prototype import ELInjectionScanner
    assert len(ERROR_SIGNS) >= 5 and len(BOOL_PAIRS) >= 2
    assert len(LDAP_ERRORS) >= 5 and len(XPATH_ERRORS) >= 5
    # EL 载荷含算术标记以便判定求值
    assert any(exp == "49" for _, exp in ELInjectionScanner.PAYLOADS)


# ---------------- v10: CSP 绕过域库 ----------------
def test_csp_bypass_hosts():
    from modules.csp import BYPASS_HOSTS
    assert "ajax.googleapis.com" in BYPASS_HOSTS
    assert len(BYPASS_HOSTS) >= 5


# ---------------- v10: 检测规则总量（扩容后） ----------------
def test_total_checks_v10():
    from core.engine import total_checks, PLAN
    assert total_checks() > 1300
    assert len(PLAN) >= 50


# ---------------- v11: 软 404 相似度过滤 ----------------
def test_soft404_similarity():
    from core.scanner import BaseScanner, ScanContext
    from core.config import ScanConfig
    from core.result import ScanResult

    class FakeResp:
        def __init__(self, status, text):
            self.status_code = status
            self.text = text
            self.headers = {}
    cfg = ScanConfig(target="http://x")
    ctx = ScanContext(cfg, ScanResult("http://x"))
    # 手动注入软 404 校准样本
    ctx.soft404 = {"statuses": {200},
                   "samples": ["<html><body>Page not found. Sorry!</body></html>"]}
    s = BaseScanner(ctx)
    # 与样本几乎一致 -> 判为软 404
    assert s.is_soft404(FakeResp(200, "<html><body>Page not found. Sorry!</body></html>")) is True
    # 完全不同的真实内容 -> 不是软 404
    assert s.is_soft404(FakeResp(200, "<html><h1>Admin Panel</h1><form>login</form></html>")) is False
    # 状态码不匹配 -> 不是软 404
    assert s.is_soft404(FakeResp(404, "whatever")) is False


# ---------------- v11: DOM XSS 源/汇 ----------------
def test_domxss_sources_sinks():
    from modules.dom_xss import SOURCES, SINKS
    # SOURCES 是正则字符串（点被转义为 \.），按子串判断关键字
    assert any("location" in s and "hash" in s for s in SOURCES)
    labels = [lbl for _, lbl in SINKS]
    assert "innerHTML" in labels and "eval" in labels
    assert len(SINKS) >= 6


# ---------------- v11: PHP 包装器 base64 判定 ----------------
def test_phpwrapper_base64():
    import base64
    from modules.phpwrappers import PHPWrapperScanner
    # 较长的 PHP 源码，base64 后超过阈值且含源码特征
    php = b"<?php echo 'hello world'; function login($u){ return true; } $x=1; ?>"
    src = base64.b64encode(php).decode()
    blob = "junk prefix " + src + " suffix junk"
    assert PHPWrapperScanner._looks_base64_blob(blob) is True
    # 普通短 base64 不含源码特征 -> 不判定
    assert PHPWrapperScanner._looks_base64_blob(base64.b64encode(b"hi").decode()) is False


# ---------------- v11: 安全头策略检查项 ----------------
def test_header_policy_checks():
    from modules.header_policy import CHECKS
    keys = [k for k, *_ in CHECKS]
    assert "referrer-policy" in keys
    assert "cross-origin-opener-policy" in keys


# ---------------- v11: 请求预算配置 ----------------
def test_max_requests_config():
    from core.config import ScanConfig
    cfg = ScanConfig(target="http://x", max_requests=500)
    assert cfg.max_requests == 500
    assert ScanConfig(target="http://x").max_requests == 0   # 默认不限制


# ---------------- v11: 检测规则总量（再扩容） ----------------
def test_total_checks_v11():
    from core.engine import total_checks, PLAN
    assert total_checks() > 1500
    assert len(PLAN) >= 60


# ---------------- v12: PoC DSL 匹配器 ---------------- 
def test_poc_dsl_eval():
    from core.poc_engine import dsl_match
    fields = {"status_code": 200, "body": "hello world abc",
              "all_headers": "Server: Nginx", "content_length": 100}
    assert dsl_match("status_code == 200", fields) is True
    assert dsl_match("status_code != 404", fields) is True
    assert dsl_match("len(body) > 5 && contains(body, 'world')", fields) is True
    assert dsl_match("contains(body, 'zzz')", fields) is False
    assert dsl_match("body =~ 'h.llo'", fields) is True
    assert dsl_match("body !~ 'zzz'", fields) is True
    assert dsl_match("contains(to_lower(all_headers), 'server: nginx')", fields) is True
    assert dsl_match("content_length >= 100 && status_code <= 200", fields) is True
    # 未知函数/语法错误不应抛异常，返回 False
    assert dsl_match("evil_func(body) == 1", fields) is False
    assert dsl_match("body ===", fields) is False


def test_poc_helpers():
    from core.poc_engine import _resolve_helpers, _hexdec, _b64
    assert _resolve_helpers("{{BaseURL}}/api", {"BaseURL": "http://h"}) == "http://h/api"
    assert _resolve_helpers("x{{base64('a')}}", {}) == "xYQ=="
    assert _resolve_helpers("{{hex_decode('4142')}}", {}) == "AB"
    assert len(_resolve_helpers("{{randstr(6)}}", {})) == 6
    assert _resolve_helpers("no placeholders", {}) == "no placeholders"
    assert _b64("a") == "YQ=="
    assert _hexdec("4142") == "AB"


def test_poc_path_list_normalization():
    from core.poc_engine import PocRunner

    class FakeScanner:
        target = "http://127.0.0.1:1"
        def url(self, p):
            return f"{self.target}/{p.lstrip('/')}"
    runner = PocRunner(FakeScanner(), [])
    # path 既可以是字符串，也可以是列表
    req = {"method": "GET", "path": ["/a", "/b"]}
    out = runner._build_request(req, {})
    assert len(out) == 2
    assert out[0][1] == "http://127.0.0.1:1/a"
    assert out[1][1] == "http://127.0.0.1:1/b"
    req2 = {"method": "GET", "path": "/single"}
    out2 = runner._build_request(req2, {})
    assert len(out2) == 1 and out2[0][1] == "http://127.0.0.1:1/single"
    req3 = {"method": "GET", "paths": ["/x", "/y"]}
    out3 = runner._build_request(req3, {})
    assert [u for _, u, _, _ in out3] == ["http://127.0.0.1:1/x", "http://127.0.0.1:1/y"]


def test_poc_payload_cap():
    from core.poc_engine import PocRunner

    class FakeScanner:
        target = "http://127.0.0.1:1"
        def url(self, p):
            return f"{self.target}/{p.lstrip('/')}"
    runner = PocRunner(FakeScanner(), [])
    req = {"attack": "clusterbomb",
           "payloads": {"a": [str(i) for i in range(100)],
                        "b": [str(i) for i in range(100)]}}
    combos = runner._payload_combos(req)
    assert len(combos) <= runner.MAX_PAYLOAD_COMBOS
    assert len(combos) == 500   # 100x100 被截断到 500


def test_poc_json_extract():
    from core.poc_engine import _json_get
    data = {"data": {"users": [{"name": "admin"}]}}
    assert _json_get(data, "data.users[0].name") == "admin"
    assert _json_get(data, "data.missing") is None


def test_poc_library_size():
    from modules.poc import load_library, poc_stats
    tpls = load_library()
    stats = poc_stats(tpls)
    assert stats["total"] >= 1000        # 1000+ PoC 模板
    assert stats["runnable"] >= 1000
    sev = stats["severity"]
    assert sev.get("critical", 0) > 100  # 高危/严重级覆盖面


def test_poc_library_no_duplicate_ids():
    from modules.poc import load_library
    tpls = load_library()
    ids = [t.get("id") for t in tpls]
    assert len(ids) == len(set(ids))   # 自定义目录与内置库去重


def test_list_pocs_tag_filter():
    import contextlib, io
    from modules.poc import list_pocs
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        tpls = list_pocs(tag="thinkphp")
    assert tpls
    from modules.poc import _tag_list
    assert all("thinkphp" in _tag_list(t.get("info") or {}) for t in tpls)


def test_poc_only_plan():
    from core.config import ScanConfig
    from core.engine import build_plan, PoCScanner
    cfg = ScanConfig(target="http://x", poc_only=True)
    plan = build_plan(cfg)
    assert len(plan) == 1 and plan[0] is PoCScanner


def test_poc_only_overrides_passive():
    from core.config import ScanConfig
    from core.engine import build_plan
    # 真被动：--passive 优先于 --poc-only，PoC 批量发包不得绕过被动过滤
    cfg = ScanConfig(target="http://x", poc_only=True, passive=True)
    assert build_plan(cfg) == []


def test_total_checks_v12():
    from core.engine import total_checks, PLAN
    assert total_checks() > 9000          # v12: PoC 库 8600+ 使总量破万
    assert len(PLAN) >= 62


# ---------------- v12.1: 版本 / canary / 模板支持 / 去重 ----------------
def test_version_source_of_truth():
    import os
    import re
    from core.version import __version__, __tool_version__
    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__)
    assert __tool_version__ == f"WebVulnScanner v{__version__}"
    path = os.path.join(os.path.dirname(__file__), "..", "pyproject.toml")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    assert re.search(r'^version\s*=\s*"%s"' % re.escape(__version__), text, re.M)


def test_canary_usable():
    from core.version import canary_usable, DEFAULT_CANARY
    assert canary_usable("abc.oast.me") is True
    assert canary_usable(DEFAULT_CANARY) is False      # 默认占位符
    assert canary_usable("") is False
    assert canary_usable("x.example.com") is False     # RFC 2606 保留域


def test_template_supported():
    from core.poc_engine import template_supported
    assert template_supported({"requests": [{"method": "GET", "path": ["/"]}]}) is True
    assert template_supported({"requests": [{"raw": ["GET / HTTP/1.1"]}]}) is True
    assert template_supported({"requests": [{"method": "GET", "race": True}]}) is False
    assert template_supported({"requests": [{"method": "TRACE"}]}) is False
    assert template_supported({"code": [{"engine": ["python"]}]}) is False


def test_tag_dedup_keeps_higher_severity():
    r = ScanResult("t")
    assert r.add("安全头缺失", "LOW", "缺 X", tag="hdr:x-frame-options") is True
    assert r.add("安全头缺失", "MEDIUM", "缺 X（更准）", tag="hdr:x-frame-options") is True
    assert r.add("安全头缺失", "LOW", "缺 X（噪音）", tag="hdr:x-frame-options") is False
    assert len(r.findings) == 1  # 防御16项：同tag只留最高等级


def test_info_category_discount():
    r = ScanResult("t")
    for i in range(50):
        r.add("安全头缺失", "LOW", f"h{i}")
    assert r.risk_score() < 50          # 配置类打折，不会把目标抬成高危


def test_set_cookie_list_parse():
    from utils.http import parse_set_cookie
    name, value, attrs = parse_set_cookie(
        "sid=abc123; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly")
    assert name == "sid" and value == "abc123"
    assert attrs["path"] == "/" and "httponly" in attrs
    assert "secure" not in attrs


# ---------------- v12.2 利用级能力 ----------------

def test_jwt_sign_verify_and_crack():
    from modules.jwt_check import sign_hs, verify_hs, forge_none, crack_hs
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": "1", "role": "user"}
    tok = sign_hs(header, payload, "secret")
    assert tok.count(".") == 2
    assert verify_hs(tok, "secret") is True
    assert verify_hs(tok, "wrong") is False
    # 内置字典里就有 "secret"，应能爆破出来
    secret, alg = crack_hs(tok)
    assert secret == "secret" and alg == "HS256"
    # alg=none 伪造：签名段为空
    forged = forge_none(header, payload)
    import base64, json
    head = json.loads(base64.urlsafe_b64decode(forged.split(".")[0] + "=="))
    assert head["alg"] == "none" and forged.endswith(".")


def test_payload_generators():
    from modules.payloads import (generate, gopher_redis_webshell,
                                  gopher_redis_cron, java_cmd, php_cmd)
    assert "ysoserial.jar" in java_cmd("id", "CommonsCollections5")
    assert "phpggc" in php_cmd("id")
    g = gopher_redis_webshell("10.0.0.5", 6379, "/var/www/html/s.php")
    assert g.startswith("gopher://10.0.0.5:6379/_") and "%0d%0a" in g
    assert "CONFIG" in g and "dbfilename" in g
    cron = gopher_redis_cron("127.0.0.1", 6379, "1.2.3.4", 9001)
    assert "/var/spool/cron/" in cron and "1.2.3.4" in cron
    assert generate("python", "id")                 # base64 pickle
    try:
        generate("nope", "id")
        raise AssertionError("未知类型应抛 ValueError")
    except ValueError:
        pass


def test_xxe_payload_builders():
    from modules.xxe import build_file_payload, build_oob_payload, build_error_payload
    p = build_file_payload("file:///etc/passwd")
    assert "<!ENTITY xxe SYSTEM" in p and "file:///etc/passwd" in p
    oob = build_oob_payload("abc.example")
    assert "% remote SYSTEM" in oob and "http://abc.example" in oob
    assert "%file;" in build_error_payload("file:///etc/passwd")


def test_ssrf_metadata_table():
    from modules.ssrf import METADATA_TARGETS, REDIS_GOPHER
    urls = " ".join(t[1] for t in METADATA_TARGETS)
    assert "169.254.169.254" in urls
    assert "metadata.google.internal" in urls
    assert "100.100.100.200" in urls          # 阿里云
    assert "metadata.tencentyun.com" in urls  # 腾讯云
    assert "file:///etc/passwd" in urls
    assert REDIS_GOPHER.startswith("gopher://")


def test_sqli_union_payload_and_lfi_cmd():
    from modules.sqli import SQLiScanner
    p = SQLiScanner._union_payload("1", ["NULL", "concat(0x7c,version())"])
    assert p == "1' UNION SELECT NULL,concat(0x7c,version())-- -"
    from modules.lfi import build_cmd_payloads, build_marked_command
    assert any("id" in x for x in build_cmd_payloads("id"))
    marked = build_marked_command("id")
    payload, start, end = marked[0]
    assert start in payload and end in payload and "id" in payload


def test_upload_form_and_candidates():
    from modules.upload import UploadScanner
    html = ('<form action="/api/up" method="post">'
            '<input type="text" name="title">'
            '<input type="file" name="avatar"></form>')
    field, extra = UploadScanner._file_field(html)
    assert field == "avatar" and extra == {"title": "wvs"}
    names = [v[0] for v in
             __import__("modules.upload", fromlist=["VARIANTS"]).VARIANTS]
    assert "wvs.php" in names and ".htaccess" in names


def test_exploit_config_defaults():
    cfg = ScanConfig("http://x")
    assert cfg.exploit is True                  # v12.2 默认开启利用级
    assert cfg.exploit_cmd == "id"
    assert cfg.upload_probe_only is False
    assert cfg.dump_limit == 20


# ---------------- v13: 服务级利用 / 攻击链 / 战利品 / 原始请求 ----------------
def test_resp_encoder():
    from modules.redis_exploit import RedisClient
    assert RedisClient.encode("PING") == b"*1\r\n$4\r\nPING\r\n"
    assert RedisClient.encode("SET", "k", "v") == (
        b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n")


def test_mysql_lenenc_parser():
    from modules.mysql_exploit import MySQLClient
    assert MySQLClient._lenenc_int(b"\xfb", 0) == (None, 1)
    assert MySQLClient._lenenc_int(b"\x05", 0) == (5, 1)
    assert MySQLClient._lenenc_int(b"\xfc\x01\x01", 0) == (257, 3)


def test_war_builder_is_zip():
    from modules.tomcat_exploit import build_war
    data = build_war("<%--x--%>")
    assert data[:2] == b"PK"
    assert b"WEB-INF/web.xml" in data


def test_raw_request_parse():
    from core.rawrequest import load_raw_request
    import os
    import tempfile
    raw = ("GET /a/b?x=1 HTTP/1.1\r\nHost: t.example\r\n"
           "Cookie: a=1; b=2\r\nX-Test: y\r\n\r\n")
    p = os.path.join(tempfile.gettempdir(), "_wvs_raw_test.txt")
    with open(p, "w", encoding="utf-8", newline="") as f:
        f.write(raw)
    d = load_raw_request(p, "https")
    assert d["target"] == "https://t.example/a/b?x=1"
    assert d["cookies"] == {"a": "1", "b": "2"}
    assert "host" not in {k.lower() for k in d["headers"]}   # Host 用于拼 target
    assert d["headers"].get("x-test") == "y"
    os.remove(p)


def test_session_store_dedup():
    from core.store import SessionStore
    s = SessionStore()
    assert s.add_cred("1.1.1.1", "redis", "", "") is True
    assert s.add_cred("1.1.1.1", "redis", "", "") is False
    assert s.count()["creds"] == 1
    assert "凭据" in s.summary_line()
    assert s.to_dict()["counts"]["creds"] == 1


def test_chain_builder():
    from core.result import ScanResult
    from core.chains import build_chains
    r = ScanResult("http://t.example")
    r.add("SQL注入", "CRITICAL", "报错注入", url="http://t.example/x?id=1")
    r.add("Redis 未授权", "CRITICAL", "Redis 未授权访问", url="1.1.1.1:6379")
    names = [c["name"] for c in build_chains(r)]
    assert any("数据提取" in n for n in names)
    assert all(c["steps"] for c in build_chains(r))


def test_add_chain_dedup():
    from core.result import ScanResult
    r = ScanResult("http://t.example")
    assert r.add_chain("链A", "HIGH", ["a", "b"]) is True
    assert r.add_chain("链A", "HIGH", ["a", "b"]) is False
    assert len(r.chains) == 1


def test_new_modules_exported():
    import modules
    from core.engine import PLAN
    for name in ("RedisExploitScanner", "MySQLExploitScanner", "TomcatExploitScanner",
                 "ActiveMQExploitScanner", "JolokiaExploitScanner", "NacosExploitScanner",
                 "SolrExploitScanner", "ElasticsearchExploitScanner", "LogPoisonScanner"):
        assert hasattr(modules, name), name
    assert len(PLAN) >= 70


def test_default_ports_and_creds():
    from modules.redis_exploit import DEFAULT_PORTS
    from modules.mysql_exploit import DEFAULT_USERS, DEFAULT_PASSWORDS
    from modules.tomcat_exploit import CREDS
    from modules.nacos_exploit import DEFAULT_CREDS
    assert 6379 in DEFAULT_PORTS
    assert "root" in DEFAULT_USERS and len(DEFAULT_PASSWORDS) >= 10
    assert any(u == "tomcat" for u, _ in CREDS)
    assert any(u == "nacos" for u, _ in DEFAULT_CREDS)


def test_v14_apispec_paths():
    from modules.apispec import SPEC_PATHS
    assert SPEC_PATHS
    assert len(SPEC_PATHS) >= 8
    assert len(set(SPEC_PATHS)) == len(SPEC_PATHS)
    assert all(p.startswith("/") for p in SPEC_PATHS)
    assert "/v2/api-docs" in SPEC_PATHS and "/swagger.json" in SPEC_PATHS


def test_v14_apispec_parse():
    import json
    from modules.apispec import parse_spec, spec_declares_security

    raw = json.dumps({
        "swagger": "2.0",
        "basePath": "/api",
        "paths": {
            "/users/{id}": {
                "parameters": [{"name": "X-Trace", "in": "header"}],
                "get": {
                    "summary": "获取用户",
                    "parameters": [
                        {"name": "id", "in": "path", "required": True},
                        {"name": "verbose", "in": "query"},
                    ],
                },
                "post": {
                    "parameters": [{
                        "name": "body", "in": "body",
                        "schema": {"properties": {"email": {"type": "string"},
                                                  "age": {"type": "integer"}}},
                    }],
                },
            },
            "/orders": {"get": {"operationId": "listOrders"}},
        },
    })
    spec = json.loads(raw)
    eps = parse_spec(spec)
    assert isinstance(eps, list)
    assert len(eps) == 3
    for ep in eps:
        assert set(ep) >= {"path", "method", "base", "params", "headers", "summary"}
        assert ep["base"] == "/api"

    get_user = [e for e in eps if e["method"] == "GET" and e["path"] == "/users/{id}"][0]
    # path 参数 id 与 query 参数 verbose 都进 params；header 参数单独进 headers
    assert get_user["params"]["id"] == "1" and get_user["params"]["verbose"] == "1"
    assert "X-Trace" in get_user["headers"] and "X-Trace" not in get_user["params"]
    assert get_user["summary"] == "获取用户"

    post_user = [e for e in eps if e["method"] == "POST"][0]
    assert post_user["params"]["email"] == "1" and post_user["params"]["age"] == "1"

    # 没有任何 security/securityDefinitions 时应判定为「未声明鉴权」
    assert spec_declares_security(spec) is False
    spec["securityDefinitions"] = {"api_key": {"type": "apiKey", "name": "X-Key",
                                               "in": "header"}}
    assert spec_declares_security(spec) is True
    # 非法输入不抛异常
    assert parse_spec({}) == [] and parse_spec(None) == []


def test_v14_authz_parse_cred():
    from modules.authz import _parse_cred
    headers, cookies = _parse_cred("a=1; b=2")
    assert cookies == {"a": "1", "b": "2"} and headers == {}
    headers, cookies = _parse_cred("Authorization: Bearer x")
    assert headers == {"Authorization": "Bearer x"} and cookies == {}
    headers, cookies = _parse_cred("Cookie: sessionid=abc; role=user")
    assert cookies == {"sessionid": "abc", "role": "user"} and headers == {}
    # 空输入不炸
    assert _parse_cred("") == ({}, {})
    assert _parse_cred(None) == ({}, {})


# ---------------- v14 服务级：docker / k8s / ssh / smb / reuse ----------------

def test_v14_docker_api_paths():
    from modules.docker_exploit import DockerScanner, API_PATHS, ESCAPE_CHECKS
    assert API_PATHS and len(API_PATHS) >= 4
    assert all(p.startswith("/") for p in API_PATHS)
    assert "/version" in API_PATHS and "/containers/json" in API_PATHS
    assert ESCAPE_CHECKS and all(set(c) >= {"path", "field", "severity", "detail"}
                                 for c in ESCAPE_CHECKS)
    assert any(c["field"] == "Privileged" for c in ESCAPE_CHECKS)
    assert DockerScanner.name == "docker"
    assert DockerScanner.payloads() == len(API_PATHS) + len(ESCAPE_CHECKS)


def test_v14_k8s_ports():
    from modules.k8s_exploit import (K8sScanner, API_PORT, KUBELET_PORT,
                                     KUBELET_RO_PORT, API_PATHS, KUBELET_PATHS)
    assert API_PORT == 6443 and KUBELET_PORT == 10250 and KUBELET_RO_PORT == 10255
    assert API_PATHS and "/version" in API_PATHS and "/api/v1/secrets" in API_PATHS
    assert KUBELET_PATHS and "/pods" in KUBELET_PATHS
    assert K8sScanner.name == "k8s"
    assert K8sScanner.payloads() == len(API_PATHS) + len(KUBELET_PATHS)


def test_v14_ssh_dict_sizes():
    from modules.ssh_exploit import (SSHScanner, DEFAULT_USERS, DEFAULT_PASSWORDS,
                                     WEAK_ALGOS, parse_banner)
    assert len(DEFAULT_USERS) > 5 and len(DEFAULT_PASSWORDS) > 5
    assert "root" in DEFAULT_USERS and "" in DEFAULT_PASSWORDS
    assert SSHScanner.payloads() == (len(DEFAULT_USERS) + len(DEFAULT_PASSWORDS)
                                     + len(WEAK_ALGOS))
    info = parse_banner("SSH-2.0-OpenSSH_7.4\r\n")
    assert info["protocol"] == "SSH" and info["proto_version"] == "2.0"
    assert info["software"] == "OpenSSH" and info["version"] == "7.4"
    # 非法 banner 不炸
    assert parse_banner("")["raw"] == "" and parse_banner("HTTP/1.1 200")["protocol"] == ""


def test_v14_smb_negotiate_packet():
    import struct
    from modules.smb_exploit import (build_negotiate, build_netbios_session_request,
                                     parse_negotiate, DIALECTS, SMB2_HEADER_SIZE,
                                     NEGOTIATE_BODY_SIZE, NETBIOS_HEADER_SIZE)
    pkt = build_negotiate()
    assert len(pkt) == (NETBIOS_HEADER_SIZE + SMB2_HEADER_SIZE
                        + NEGOTIATE_BODY_SIZE + 2 * len(DIALECTS))
    assert int.from_bytes(pkt[1:4], "big") == len(pkt) - NETBIOS_HEADER_SIZE
    assert pkt[4:8] == b"\xfeSMB"
    # StructureSize / Command / DialectCount 字段位置
    assert struct.unpack("<H", pkt[4 + 4:4 + 6])[0] == SMB2_HEADER_SIZE
    assert struct.unpack("<H", pkt[4 + 12:4 + 14])[0] == 0          # NEGOTIATE
    assert struct.unpack("<H", pkt[4 + SMB2_HEADER_SIZE + 2:
                                 4 + SMB2_HEADER_SIZE + 4])[0] == len(DIALECTS)
    # 自定义方言（含 3.1.1）也能正确增长
    assert len(build_negotiate((0x0202, 0x0311))) == (NETBIOS_HEADER_SIZE
                                                     + SMB2_HEADER_SIZE
                                                     + NEGOTIATE_BODY_SIZE + 4)

    nb = build_netbios_session_request()
    assert nb[0] == 0x81 and int.from_bytes(nb[1:3], "big") == len(nb) - 3
    assert len(nb) == 3 + 68

    resp = bytearray(70)
    resp[0:4] = b"\xfeSMB"
    resp[66:68] = b"\x01\x00"          # SIGNING_ENABLED
    resp[68:70] = b"\x02\x03"          # 0x0302
    info = parse_negotiate(bytes(resp))
    assert info["dialect"] == 0x0302 and info["version"] == "SMB 3.0.2"
    assert info["signing_enabled"] and not info["signing_required"]
    resp[66:68] = b"\x03\x00"          # ENABLED | REQUIRED
    assert parse_negotiate(bytes(resp))["signing_required"] is True
    assert parse_negotiate(b"\xffSMB" + b"\x00" * 60)["smb1"] is True
    assert parse_negotiate(b"")["status"] == -1


def test_v14_reuse_target_services():
    from modules.reuse import (ReuseScanner, TARGET_SERVICES, parse_ports,
                               basic_auth_header, same_segment)
    assert 6379 in TARGET_SERVICES and TARGET_SERVICES[6379] == "redis"
    assert TARGET_SERVICES[3306] == "mysql" and TARGET_SERVICES[22] == "ssh"
    assert 8080 in TARGET_SERVICES and 9200 in TARGET_SERVICES
    assert TARGET_SERVICES[5432] == "postgres"
    assert ReuseScanner.name == "reuse" and ReuseScanner.passive is False
    assert ReuseScanner.payloads() == len(TARGET_SERVICES)
    assert parse_ports("22,3306,6379") == [22, 3306, 6379]
    assert parse_ports("") == [] and parse_ports("abc,99999") == []
    assert basic_auth_header("root", "123456") == "Basic cm9vdDoxMjM0NTY="
    assert same_segment("10.0.0.5", "10.0.0.9") is True
    assert same_segment("10.0.1.5", "10.0.0.9") is False


def test_v14_categories_normalize():
    from core.categories import ALL, normalize, owasp_of
    assert normalize("SQL注入") == "SQL 注入"
    assert normalize("Redis未授权") == "Redis 未授权"
    assert normalize("Nope") == "Nope"
    assert len(ALL) >= 70
    assert owasp_of("SQL 注入").startswith("A03")
    assert owasp_of("完全不存在") == ""


def test_v14_registry_complete():
    from core import registry
    scanners = registry.all_scanners()
    names = [getattr(c, "name", "") for c in scanners]
    assert len(scanners) >= 78
    assert len(names) == len(set(names))
    assert registry.missing_meta() == ([], [])
    assert registry.checks_total() > 10000
    assert registry.get("poc") is not None


def test_v14_snapshot_similarity():
    from core.scanner import body_similarity, normalize_body
    a = normalize_body("Order 12345 not found at 2024-01-01")
    b = normalize_body("Order 99999 not found at 2025-12-31")
    assert a == b
    assert body_similarity(a, b) == 1.0
    assert body_similarity("abc", "xyz") < 0.5


def test_v14_db_roundtrip(tmp_path=None):
    import tempfile, os
    from core.db import open_db
    from core.result import ScanResult
    r = ScanResult("http://example.com")
    r.add("SQL 注入", "CRITICAL", "布尔盲注", evidence="id=1", url="http://example.com/x?id=1")
    r.add("安全头缺失", "LOW", "缺少 CSP")
    d = os.path.join(tempfile.mkdtemp(), "t.db")
    db = open_db(d)
    sid = db.save(r)
    assert sid
    assert len(db.findings(sid)) == 2
    assert len(db.seen_keys(sid)) == 2
    r2 = ScanResult("http://example.com")
    r2.add("SQL 注入", "CRITICAL", "布尔盲注", evidence="id=1", url="http://example.com/x?id=1")
    r2.add("XSS", "HIGH", "反射型")
    diff = db.diff(sid, r2)
    assert len(diff["added"]) == 1 and diff["added"][0]["category"] == "XSS"
    assert len(diff["fixed"]) == 1
    db.close()


def test_v14_sarif_structure():
    import json, tempfile, os
    from core.result import ScanResult
    from utils.report import save_sarif
    r = ScanResult("http://example.com")
    r.add("SQL 注入", "CRITICAL", "报错注入", evidence="token=abc",
          url="http://example.com/a?id=1", confidence="确认")
    out = os.path.join(tempfile.mkdtemp(), "r.sarif")
    assert save_sarif(r, out)
    with open(out, encoding="utf-8") as fh:
        data = json.load(fh)
    assert data["version"] == "2.1.0"
    res = data["runs"][0]["results"][0]
    assert res["level"] == "error"
    assert res["properties"]["severity"] == "CRITICAL"
    assert res["properties"]["owasp"].startswith("A03")


def test_v14_redact_text():
    from utils.report import _redact_text
    out = _redact_text("password=hunter2 token: abcdef123456 user@a.com 13800138000")
    assert "hunter2" not in out
    assert "user@a.com" not in out
    assert "13800138000" not in out


def test_v14_scaffold_helpers():
    from core.scaffold import _pascal, checklist
    assert _pascal("my_check") == "MyCheckScanner"
    text = checklist("my_check", "MyCheckScanner")
    assert "registry" in text and "MyCheckScanner" in text


def test_v14_oob_null(monkeypatch=None):
    from core.config import ScanConfig
    from core.oob import build_oob
    cfg = ScanConfig("http://example.com")
    client = build_oob(cfg)
    assert client.usable() is False
    assert client.hits() == []


def test_shared_connection_pool():
    """P1：主会话与线程会话共享同一连接池适配器，cookie 仍隔离。"""
    import threading

    from core.config import ScanConfig
    from core.result import ScanResult
    from core.scanner import ScanContext

    cfg = ScanConfig(target="http://127.0.0.1", threads=10)
    ctx = ScanContext(cfg, ScanResult("http://127.0.0.1"))
    adapters = set()

    def grab():
        sess = ctx.thread_session()
        adapters.add(id(sess.get_adapter("http://x")))
        sess.cookies.set("k", threading.current_thread().name)

    threads = [threading.Thread(target=grab, name=f"t{i}") for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(adapters) == 1
    assert id(ctx.session.get_adapter("http://x")) in adapters
    assert "k" not in [c.name for c in ctx.session.cookies]
    assert ctx._adapter._pool_block is True
    ctx.close()
    ctx.close()                       # 重复调用安全


def test_poc_lint_rules():
    """P1：poc_lint 能抓重复 id/非法 severity/坏 matcher，放行合规模板。"""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "poc_lint", os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "tools", "poc_lint.py"))
    lint = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lint)

    good = {"id": "my-panel", "info": {"name": "x", "author": "a",
            "severity": "medium", "tags": "panel"},
            "http": [{"method": "GET", "path": ["{{BaseURL}}/admin"],
                      "matchers": [{"type": "word", "words": ["Admin"]}]}]}
    errors, warnings = lint.lint_template(good, {})
    assert errors == [] and warnings == []

    bad = {"id": "my-panel", "info": {"severity": "unknown"},
           "http": [{"method": "GET",
                     "matchers": [{"type": "xpath"},
                                  {"type": "binary", "binary": ["zz"]},
                                  {"type": "regex", "regex": ["(["]}]}]}
    errors, _ = lint.lint_template(bad, {"my-panel": "other.yaml"})
    joined = " ".join(errors)
    assert "重复" in joined and "severity" in joined
    assert "path" in joined and "xpath" in joined and "正则" in joined
    assert "binary hex 非法" in joined


def test_binary_matcher():
    """binary matcher 在原始字节上匹配 hex 文件头（SQLite/ZIP 等）。"""
    from core.poc_engine import PocRunner

    class FakeScanner:
        target = "http://127.0.0.1:1"
        def url(self, p):
            return f"{self.target}/{p.lstrip('/')}"

    class Resp:
        status_code = 200
        headers = {"Content-Type": "application/octet-stream"}
        content = b"SQLite format 3\x00" + b"\x00" * 84
        text = content.decode("utf-8", "ignore")

    runner = PocRunner(FakeScanner(), [])
    sqlite = {"type": "binary", "part": "body",
              "binary": ["53514C69746520666F726D6174203300"]}
    assert runner._match_one(sqlite, Resp(), {}, 0) is True
    zip_magic = {"type": "binary", "part": "body", "binary": ["504B0304"]}
    assert runner._match_one(zip_magic, Resp(), {}, 0) is False
    either = {"type": "binary", "part": "body", "condition": "or",
              "binary": ["504B0304", "53514c69746520666f726d6174203300"]}
    assert runner._match_one(either, Resp(), {}, 0) is True
    bad_hex = {"type": "binary", "part": "body", "binary": ["zz"]}
    assert runner._match_one(bad_hex, Resp(), {}, 0) is False


def test_pdf_and_template_report():
    """P1：PDF 导出结构合法；HTML 模板定制生效且缺省外观不变。"""
    import tempfile

    from core.result import ScanResult
    from utils.report import save_html, save_pdf

    result = ScanResult("https://example.com", min_severity="low")
    result.add("SQL 注入", "CRITICAL", "参数 id 存在布尔盲注",
               url="https://example.com/item?id=1")
    result.finish()
    with tempfile.TemporaryDirectory() as td:
        pdf = os.path.join(td, "r.pdf")
        save_pdf(result, pdf, template={"title": "测试报告", "org": "火柴实验室"})
        data = open(pdf, "rb").read()
        assert data.startswith(b"%PDF-1.4")
        assert data.rstrip().endswith(b"%%EOF")
        assert b"/Type /Page " in data

        html = os.path.join(td, "r.html")
        save_html(result, html, template={"title": "测试报告", "org": "火柴实验室",
                                          "accent": "#ff6600"})
        text = open(html, encoding="utf-8").read()
        assert "测试报告" in text and "火柴实验室" in text and "#ff6600" in text

        plain = os.path.join(td, "plain.html")
        save_html(result, plain)
        text = open(plain, encoding="utf-8").read()
        assert "扫描报告 - https://example.com" in text and "#58a6ff" in text


def test_gui_split_structure():
    """P1：GUI 拆分后 ScannerGUI 方法集完整（views/controller/app）。"""
    try:
        from gui.app import ScannerGUI
    except Exception:
        return                        # 无 Tk 环境跳过
    for name in ("_build_ui", "_build_left_panel", "_populate_tree",
                 "_worker", "start_scan", "export_report", "_on_close"):
        assert callable(getattr(ScannerGUI, name)), name
    assert ScannerGUI._parse_headers("A: 1; B: 2") == {"A": "1", "B": "2"}
    assert ScannerGUI._parse_cookies("a=1; b=2") == {"a": "1", "b": "2"}


# ---------------- 回归：GUI / passive / no-exploit / SARIF / update_pocs
def test_gui_imports_and_construction_smoke():
    """GUI 漏导入回归：静态未定义名检查 + 有显示时真构造一遍。"""
    import ast
    import builtins
    import glob

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for path in sorted(glob.glob(os.path.join(root, "gui", "*.py"))):
        tree = ast.parse(open(path, encoding="utf-8").read())
        bound = set(dir(builtins)) | {"__file__", "__name__"}
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    bound.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                   ast.ClassDef)):
                bound.add(node.name)
            elif isinstance(node, ast.arg):
                bound.add(node.arg)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                bound.add(node.id)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                bound.add(node.name)
        undefined = {n.id for n in ast.walk(tree)
                     if isinstance(n, ast.Name)
                     and isinstance(n.ctx, ast.Load)} - bound
        assert not undefined, f"{os.path.basename(path)} 未定义名: {undefined}"

    from gui import views
    from gui.theme import APP_TITLE, _severity_order, _split_list
    from gui.widgets import _TextStream
    assert views.APP_TITLE == APP_TITLE
    assert _split_list("cve, rce；panel") == ["cve", "rce", "panel"]
    assert _severity_order()["CRITICAL"] == 0
    posted = []

    class FakeApp:
        def _post(self, fn, *args):
            posted.append((fn, args))

        def _append_log(self, line):
            pass

    stream = _TextStream(FakeApp())
    stream.write("第一行\n第二行\n")
    assert [a for _, a in posted] == [("第一行",), ("第二行",)]

    # 构造冒烟：无显示环境跳过（CI 可用 xvfb-run 跑出真构造）
    try:
        import tkinter as tk
        from gui.app import ScannerGUI
        root_win = tk.Tk()
    except Exception:
        return
    backup = sys.stdout
    try:
        app = ScannerGUI(root_win)
        root_win.update_idletasks()
        assert app.target_var is not None and app.tree is not None
        app._on_close()
    finally:
        sys.stdout = backup


def _bare_controller():
    from gui.controller import ControllerMixin
    obj = object.__new__(ControllerMixin)
    obj._alive = True
    return obj


def test_gui_target_input_wins_over_imported():
    """改了输入框就扫输入框的，不被旧导入列表带偏。"""
    class Var:
        def __init__(self, v=""):
            self.v = v

        def get(self):
            return self.v

        def set(self, v):
            self.v = v

    ctl = _bare_controller()
    ctl._targets = ["http://old1.example", "http://old2.example"]
    ctl.target_var = Var("http://old1.example")
    ctl.targets_var = Var("")
    # 未改动：扫整个导入列表
    assert ctl._resolve_targets() == ["http://old1.example",
                                      "http://old2.example"]
    # 改过输入框：只扫新目标，且旧列表被同步掉
    ctl.target_var.set("http://new.example")
    assert ctl._resolve_targets() == ["http://new.example"]
    assert ctl._targets == ["http://new.example"]
    # 清空输入框：报错路径，不回退旧目标
    ctl.target_var.set("  ")
    assert ctl._resolve_targets() == []


def test_gui_pump_recovers_from_callback_error():
    """UI 泵回调抛异常后：后续回调照跑、下一轮照常排期。"""
    import io
    import queue as queue_mod

    ctl = _bare_controller()
    ctl._ui_queue = queue_mod.Queue()
    scheduled = []

    class FakeRoot:
        def after(self, ms, fn):
            scheduled.append((ms, fn))
            return "pump-id"

    ctl.root = FakeRoot()
    ran = []

    def boom():
        raise RuntimeError("回调炸了")

    ctl._ui_queue.put((boom, ()))
    ctl._ui_queue.put((lambda: ran.append("ok"), ()))
    old_stderr = sys.__stderr__
    sys.__stderr__ = io.StringIO()
    try:
        ctl._pump_ui()                  # 不应抛
        ctl._safe_call(boom, ())        # 也不应抛
    finally:
        sys.__stderr__ = old_stderr
    assert ran == ["ok"]
    assert scheduled == [(40, ctl._pump_ui)]


def test_update_pocs_delete_guard():
    """源为空 / 删除超阈值：整单拒绝且不写任何文件。"""
    import importlib.util
    import tempfile

    spec = importlib.util.spec_from_file_location(
        "update_pocs_guard", os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "tools", "update_pocs.py"))
    up = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(up)

    def tpl(tid):
        return (f"id: {tid}\ninfo:\n  name: {tid}\n  severity: low\n"
                "http:\n  - method: GET\n    path:\n"
                "      - \"{{BaseURL}}/\"\n")

    def write(base, rel, text):
        path = os.path.join(base, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    with tempfile.TemporaryDirectory() as td:
        src, dest = os.path.join(td, "src"), os.path.join(td, "dest")
        manifest = os.path.join(td, "local-patches.json")
        for i in range(30):
            write(dest, f"t{i}.yaml", tpl(f"t{i}"))
        write(src, "t0.yaml", tpl("t0"))
        write(src, "new.yaml", tpl("new"))

        # 拟删 29 个 > max(20, 30*10%)：拒绝，dest 原样、new 未写入
        try:
            up.sync(src, dest, manifest_path=manifest)
            raise AssertionError("超阈值删除未被拒绝")
        except up.SyncRefused:
            pass
        assert len(os.listdir(dest)) == 30
        assert not os.path.exists(os.path.join(dest, "new.yaml"))

        # 源为空：拒绝（sync 与 record_patches 都拒），dest 原样
        empty = os.path.join(td, "empty")
        os.makedirs(empty)
        for fn in (lambda: up.sync(empty, dest, manifest_path=manifest),
                   lambda: up.record_patches(empty, dest, manifest)):
            try:
                fn()
                raise AssertionError("空源未被拒绝")
            except up.SyncRefused:
                pass
        assert len(os.listdir(dest)) == 30

        # 显式放行后才真正执行大批删除
        added, _, removed, _, _ = up.sync(
            src, dest, manifest_path=manifest, allow_mass_delete=True)
        assert added == ["new.yaml"] and len(removed) == 29
        assert sorted(os.listdir(dest)) == ["new.yaml", "t0.yaml"]


def test_sarif_redact_opt_in():
    """SARIF 默认不脱敏；--redact 才抹 Authorization/Cookie。"""
    import tempfile

    from core import evidence
    from core.result import ScanResult
    from utils.report import save_sarif

    assert ScanConfig(target="http://x").redact is False
    r = ScanResult("http://example.com", min_severity="low")
    r.add("SQL 注入", "CRITICAL", "报错注入",
          evidence="Authorization: Bearer SECRETTOKEN123\n"
                   "Cookie: sid=SECRETCOOKIE456",
          url="http://example.com/a?id=1", confidence="确认",
          http_request="GET /a HTTP/1.1\nAuthorization: Bearer SECRETTOKEN123\n"
                       "Cookie: sid=SECRETCOOKIE456",
          http_response="HTTP/1.1 200 OK\nSet-Cookie: sid=SECRETCOOKIE456")
    with tempfile.TemporaryDirectory() as td:
        plain = os.path.join(td, "plain.sarif")
        save_sarif(r, plain)                       # 默认不脱敏
        text = open(plain, encoding="utf-8").read()
        assert "SECRETTOKEN123" in text and "SECRETCOOKIE456" in text

        redacted = os.path.join(td, "redacted.sarif")
        save_sarif(r, redacted, redact=True)
        text = open(redacted, encoding="utf-8").read()
        assert "SECRETTOKEN123" not in text
        assert "SECRETCOOKIE456" not in text
        assert "Authorization: ***" in text

    # CLI：--redact 才打开，缺省为 None（不覆盖配置），--no-redact 兼容
    import main as cli
    old_argv = sys.argv
    try:
        sys.argv = ["main.py", "http://x", "--redact"]
        assert cli.parse_args().redact is True
        sys.argv = ["main.py", "http://x"]
        assert cli.parse_args().redact is None
        sys.argv = ["main.py", "http://x", "--no-redact"]
        assert cli.parse_args().redact is False
    finally:
        sys.argv = old_argv

    # 证据捕获同样默认原样、redact_secrets=True 才抹
    import requests
    req = requests.Request(
        "GET", "http://t/", headers={"Authorization": "Bearer SECRETTOKEN123",
                                     "Cookie": "sid=SECRETCOOKIE456"}).prepare()
    assert "SECRETTOKEN123" in evidence.dump_request(req)
    masked = evidence.dump_request(req, redact_secrets=True)
    assert "SECRETTOKEN123" not in masked and "SECRETCOOKIE456" not in masked


class _FakeResp:
    def __init__(self, status=200, text="", json_data=None):
        self.status_code = status
        self.text = text
        self.content = text.encode()
        self.headers = {}
        self.raw = None
        self.reason = "OK"
        self.request = None
        self._json = json_data

    def __bool__(self):
        # 与 requests.Response 一致：bool(resp) 等价于 status < 400。
        # 此前 fake 恒真，掩盖了 `if r` 把 500 报错页丢掉的漏报。
        return self.status_code < 400

    def json(self):
        if self._json is None:
            raise ValueError("not json")
        return self._json


def test_passive_true_passive():
    """passive：框架拦非安全方法/批量探测，模块不爆破不实测危险方法。"""
    from core.config import ScanConfig
    from core.engine import build_plan
    from core.result import ScanResult
    from core.scanner import BaseScanner, ScanContext

    cfg = ScanConfig(target="http://127.0.0.1", passive=True, exploit=True,
                     min_severity="low", retries=0)
    ctx = ScanContext(cfg, ScanResult("http://127.0.0.1", min_severity="low"))
    try:
        scanner = BaseScanner(ctx)
        sent = []

        class FakeSession:
            def request(self, method, url, **kw):
                sent.append((method, url))
                return _FakeResp(200, "ok")

        scanner.thread_session = lambda: FakeSession()
        for method in ("PUT", "DELETE", "PATCH", "POST", "MOVE", "TRACE"):
            assert scanner.request(method, "http://127.0.0.1/x") is None
        assert sent == []                          # 一个都没发出去
        assert scanner.get("http://127.0.0.1/") is not None
        assert sent == [("GET", "http://127.0.0.1/")]
        # 批量路径探测：未缓存不发新请求；软 404 校准也不发
        assert scanner.probe_get("http://127.0.0.1/guess") is None
        scanner.calibrate_soft404()
        assert sent == [("GET", "http://127.0.0.1/")]

        # 计划层：批量/主动模块不进被动计划，真被动模块保留
        names = {getattr(c, "name", "") for c in build_plan(cfg)}
        assert not ({"poc", "templates", "apispec", "graphql",
                     "graphqldeep", "dirbust", "exposure"} & names)
        assert {"methods", "jwt", "headers"} <= names

        # methods：被动只看 OPTIONS 公布，不实发 PUT/DELETE
        from modules.methods import MethodScanner
        ms = MethodScanner(ctx)
        ms.request = lambda *a, **kw: (_ for _ in ()).throw(
            AssertionError("被动模式实发了危险方法"))
        ms._probe_dangerous({"GET", "PUT", "DELETE"})
        assert any("PUT" in f.detail for f in ctx.result.findings)

        # jwt：被动不爆破（exploit 开着也不行）
        import modules.jwt_check as jwt_mod
        token = jwt_mod.sign_hs({"alg": "HS256"}, {"sub": "1"}, "secret")
        called = []
        orig_crack = jwt_mod.crack_hs
        jwt_mod.crack_hs = lambda *a, **kw: called.append(a) or (None, "")
        try:
            jwt_mod.JWTScanner(ctx)._analyze(token)
        finally:
            jwt_mod.crack_hs = orig_crack
        assert called == []
    finally:
        ctx.close()


def test_no_exploit_never_creates_or_writes():
    """--no-exploit：不建管理员/不写 JSP/不建容器（正常模式不受影响）。"""
    from core.config import ScanConfig
    from core.result import ScanResult
    from core.scanner import ScanContext
    from modules.activemq_exploit import ActiveMQExploitScanner
    from modules.docker_exploit import DockerScanner
    from modules.nacos_exploit import NacosExploitScanner
    from modules.solr_exploit import SolrExploitScanner
    from modules.tomcat_exploit import TomcatExploitScanner

    def make_ctx(exploit):
        cfg = ScanConfig(target="http://127.0.0.1", exploit=exploit,
                         min_severity="low", retries=0)
        return ScanContext(cfg, ScanResult("http://127.0.0.1",
                                           min_severity="low"))

    ctx = make_ctx(exploit=False)
    try:
        calls = []

        def recorder(resp):
            def _call(method_or_url, url=None, **kw):
                calls.append((method_or_url, url))
                return resp
            return _call

        # Nacos：不建管理员（只允许默认口令登录检测）
        nacos = NacosExploitScanner(ctx)
        nacos.request_method = recorder(_FakeResp(200, ""))
        nacos.run()
        assert not any("/auth/users" in str(u) for _, u in calls)
        assert calls and all("/auth/login" in str(u) for _, u in calls)

        # ActiveMQ：只 GET fileserver，不 PUT/MOVE 写 JSP
        calls.clear()
        amq = ActiveMQExploitScanner(ctx)
        amq.get = recorder(_FakeResp(200, "fileserver"))
        amq.request_method = recorder(_FakeResp(201, ""))
        amq.run()
        assert [m for m, _ in calls] == ["http://127.0.0.1/fileserver/"]

        # Tomcat：CVE PUT 与 WAR 部署都不发
        calls.clear()
        tomcat = TomcatExploitScanner(ctx)
        tomcat.request_method = recorder(_FakeResp(201, ""))
        tomcat.put = recorder(_FakeResp(200, ""))
        tomcat.get = recorder(_FakeResp(200, ""))
        tomcat._cve_2017_12617()
        tomcat._deploy({"Authorization": "Basic x"})
        assert calls == []

        # Docker：连 /containers/create 都不 POST
        docker = DockerScanner(ctx)
        docker.post = recorder(_FakeResp(201, "", {"Id": "abc"}))
        docker._check_write("http://127.0.0.1:2375", "127.0.0.1", 2375)
        assert calls == []

        # Solr：不 POST 改 config
        solr = SolrExploitScanner(ctx)
        solr.get = recorder(_FakeResp(200, "", {"status": {"core1": {}}}))
        solr.request_method = recorder(_FakeResp(200, ""))
        solr.run()
        assert all("cores" in str(m) for m, _ in calls)
    finally:
        ctx.close()

    # 正常模式（exploit 开）行为不变：该建的照建
    ctx = make_ctx(exploit=True)
    try:
        calls = []
        nacos = NacosExploitScanner(ctx)

        def nacos_call(method, url, **kw):
            calls.append(url)
            return _FakeResp(200, "create user ok")

        nacos.request_method = nacos_call
        assert nacos._cve_2021_29441() is True
        assert any("/auth/users" in u for u in calls)

        docker = DockerScanner(ctx)
        posted = []
        docker.post = lambda url, **kw: posted.append(url) or _FakeResp(
            400, "")
        docker._check_write("http://127.0.0.1:2375", "127.0.0.1", 2375)
        assert posted and "containers/create" in posted[0]
    finally:
        ctx.close()


def test_sqli_error_patterns_cover_classics():
    """经典 MySQL 报错串必须命中，否则报错型 SQLi 会漏报。"""
    import re

    from modules.sqli import ERROR_PATTERNS

    samples = [
        "You have an error in your SQL syntax; check the manual that corresponds "
        "to your MySQL server version for the right syntax to use near \"x\"",
        "Unknown column 'foo' in 'where clause'",
        "Table 'shop.users' doesn't exist",
    ]
    for body in samples:
        assert any(re.search(p, body, re.I) for p in ERROR_PATTERNS), body

def test_poc_combo_cap_zero_means_unlimited():
    """--max-combos 0 必须真正不设上限；正数则截断。"""
    from core.config import ScanConfig
    from core.poc_engine import PocRunner

    class S:
        def __init__(self, cfg):
            self.config = cfg

    cfg = ScanConfig(target="http://x")
    cfg.max_combos = 0
    r = PocRunner(S(cfg), [])
    assert r._combo_cap() == 0
    assert r._capped(1000000) == 1000000
    cfg.max_combos = 50
    assert r._capped(1000000) == 50


def test_poc_part_index_reads_previous_response():
    """req-condition 的 body_1/body_2 必须能取到对应前序响应。"""
    from core.poc_engine import PocRunner

    class S:
        config = None

    class R:
        def __init__(self, code, text):
            self.status_code = code
            self.text = text
            self.headers = {}
            self.content = text.encode()

    r = PocRunner(S(), [])
    state = {"responses": [R(200, "first"), R(404, "second")]}
    last = R(500, "last")
    assert r._part_text(last, "body_1", state) == "first"
    assert r._part_text(last, "body_2", state) == "second"
    assert r._part_text(last, "body_9", state) == "last"
    assert r._part_text(last, "status_1", state) == last.text  # 非下标写法回落


def test_parallel_workers_bounds():
    from core.config import ScanConfig
    from core.engine import _parallel_workers

    c = ScanConfig(target="http://x")
    c.parallel_workers = 3
    assert _parallel_workers(c) == 3
    c.parallel_workers = 100
    c.threads = 10
    assert _parallel_workers(c) == 10          # 不超过 threads 本身
    c.parallel_workers = 1
    assert _parallel_workers(c) == 1


def test_upload_candidates_extract_json_and_location():
    """上传落点：JSON 字段、Location 头、目录猜测都要覆盖。"""
    from core.config import ScanConfig
    from modules.upload import UploadScanner

    class Resp:
        status_code = 200
        headers = {"Location": "/media/wvs.php"}
        text = '{"url":"/uploads/wvs.php","path":"/files"}'

    class Fake:
        target = "http://t/"
        config = ScanConfig(target="http://t/")

        def url(self, path):
            return "http://t" + path if path.startswith("/") else path

        def get(self, *_a, **_k):
            return None

    out = UploadScanner._candidates(Fake(), Resp.text, "wvs.php", Resp())
    assert "http://t/uploads/wvs.php" in out
    assert "http://t/files/wvs.php" in out
    assert "http://t/media/wvs.php" in out
    assert any(u.endswith("/uploads/wvs.php") for u in out)


def test_mysql_webroots_merge_and_dedup():
    from core.config import ScanConfig
    from modules.mysql_exploit import MySQLExploitScanner

    class Fake:
        pass

    f = Fake()
    c = ScanConfig(target="http://t")
    c.mysql_webroot = "/var/www/html/"
    c.webroots = ["/srv/www/", "/var/www/html"]
    f.config = c
    assert MySQLExploitScanner._webroots(f) == ["/var/www/html", "/srv/www"]


# ==========================================================================
# v14.2：中高危门槛 / 报文取证 / 多目标合并
# ==========================================================================
def test_severity_floor_filters_and_counts():
    from core.result import ScanResult

    r = ScanResult("http://t", min_severity="high")
    assert r.add("SQL 注入", "LOW", "x", "e", "http://t") is False
    assert r.suppressed == 1 and not r.findings
    assert r.add("SQL 注入", "HIGH", "x", "e", "http://t") is True
    assert r.suppressed == 1 and len(r.findings) == 1


def test_severity_helpers_normalize():
    from core import severity

    assert severity.floor_of("MEDIUM") == "MEDIUM"
    assert severity.floor_of("bogus") == "MEDIUM"
    assert severity.below("LOW", "medium") is True
    assert severity.below("CRITICAL", "medium") is False
    assert "高危" in severity.describe("high")
    assert "严重" in severity.describe("critical")


def test_evidence_redacts_secrets():
    from core import evidence

    raw_req = ("GET /?token=abcdef HTTP/1.1\r\n"
               "Host: t\r\nCookie: sid=secret\r\n"
               "Authorization: Bearer xyz\r\n\r\n")
    out = evidence.redact(raw_req)
    assert "abcdef" not in out and "sid=secret" not in out
    assert "Bearer xyz" not in out
    assert out.count("***") >= 3


def test_evidence_dump_and_store_lookup():
    import requests

    from core import evidence

    req = requests.Request("POST", "http://t/a?x=1", data="k=v",
                           headers={"X-T": "1"}).prepare()
    dump = evidence.dump_request(req)
    assert dump.startswith("POST /a?x=1 HTTP/1.1")
    assert "X-T: 1" in dump

    store = evidence.EvidenceStore(limit=20)
    store.record("POST", req.url, dump, "HTTP/1.1 200 OK\r\n\r\nok")
    assert store.get("http://t/a?x=1") is not None      # 精确
    assert store.get("http://t/a") is not None          # 去 query 回落
    for i in range(30):
        store.record("GET", "http://t/p%d" % i, dump, dump)
    assert len(store) <= 20                             # 环形上限（下限 20 条）


def test_result_merge_and_http_fields():
    from core.result import ScanResult

    a = ScanResult("http://t", min_severity="low")
    a.add("SQL 注入", "HIGH", "u", "e", "http://t/?id=1",
          http_request="GET /?id=1 HTTP/1.1", http_response="HTTP/1.1 200 OK")
    a.add("XSS", "LOW", "x", "e", "http://t/?q=1")
    b = ScanResult("http://u", min_severity="low")
    b.add("SQL 注入", "HIGH", "u", "e", "http://t/?id=1")   # 与 a 重复
    b.add("SSRF", "MEDIUM", "s", "e", "http://u/f")

    merged = a.merge(b)
    assert merged is a
    assert len(a.findings) == 3                              # 去重后 3 条
    f = [x for x in a.findings if x.category == "SQL 注入"][0]
    assert "GET /?id=1" in f.http_request
    assert f.to_dict()["http"]["response"].startswith("HTTP/1.1 200")


def test_registry_severity_ceiling():
    from core import registry

    assert registry.ceiling("info") == "INFO"
    assert registry.ceiling("sqli") == "HIGH"
    assert "info" in registry.modules_below("medium")
    assert "cveversion" in registry.modules_below("medium")
    assert registry.ceiling("not-exist") == "HIGH"           # 未知模块按高价值处理


def test_update_pocs_local_patch_preservation():
    """本地补丁保留：上游未变保留/上游变了重放/冲突保留/删除新增不被抹。"""
    import importlib.util
    import shutil
    import tempfile

    spec = importlib.util.spec_from_file_location(
        "update_pocs", os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "tools", "update_pocs.py"))
    up = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(up)

    def tpl(tid, severity, desc):
        return (f"id: {tid}\ninfo:\n  name: {tid}\n  severity: {severity}\n"
                f"  description: {desc}\n  tags: test\n"
                "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n")

    def write(base, rel, text):
        path = os.path.join(base, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def read(base, rel):
        with open(os.path.join(base, rel), encoding="utf-8") as fh:
            return fh.read()

    with tempfile.TemporaryDirectory() as td:
        src, dest = os.path.join(td, "src"), os.path.join(td, "dest")
        manifest = os.path.join(td, "local-patches.json")
        # 上游 v1，本地在此基础上：改 a 的 severity、删 c、新增 local
        for rel, text in [("a.yaml", tpl("a", "unknown", "v1")),
                          ("b.yaml", tpl("b", "low", "v1")),
                          ("c.yaml", tpl("c", "low", "v1")),
                          ("d.yaml", tpl("d", "low", "v1"))]:
            write(src, rel, text)
            write(dest, rel, text)
        write(dest, "a.yaml", tpl("a", "medium", "v1"))
        os.remove(os.path.join(dest, "c.yaml"))
        write(dest, "local.yaml", tpl("local", "info", "mine"))

        patches = up.record_patches(src, dest, manifest)
        assert {k: v["type"] for k, v in patches.items()} == {
            "a.yaml": "modified", "c.yaml": "deleted", "local.yaml": "added"}

        # 情况1：上游未变 -> 全部保留，零增删改
        added, updated, removed, preserved, conflicts = up.sync(
            src, dest, manifest_path=manifest)
        assert (added, updated, removed, conflicts) == ([], [], [], [])
        assert {r for r, _ in preserved} == {"a.yaml", "c.yaml", "local.yaml"}
        assert "severity: medium" in read(dest, "a.yaml")

        # 情况2：上游 v2 改 a 的 description（与补丁不重叠）、更新 b、
        # 新增 e、删除 d、更新已被本地删除的 c
        write(src, "a.yaml", tpl("a", "unknown", "v2-upstream"))
        write(src, "b.yaml", tpl("b", "low", "v2"))
        write(src, "c.yaml", tpl("c", "low", "v2"))
        write(src, "e.yaml", tpl("e", "high", "new"))
        os.remove(os.path.join(src, "d.yaml"))
        added, updated, removed, preserved, conflicts = up.sync(
            src, dest, manifest_path=manifest)
        assert added == ["e.yaml"] and removed == ["d.yaml"]
        assert set(updated) == {"a.yaml", "b.yaml"}
        merged = read(dest, "a.yaml")          # 补丁重放：两处改动都在
        assert "severity: medium" in merged and "v2-upstream" in merged
        assert not os.path.exists(os.path.join(dest, "c.yaml"))
        assert [r for r, _ in conflicts] == ["c.yaml"]   # 删除 vs 上游更新
        assert os.path.exists(os.path.join(dest, "local.yaml"))

        # 情况3：上游改同一行 severity -> 冲突，本地版原样保留
        write(src, "a.yaml", tpl("a", "high", "v2-upstream"))
        *_, conflicts = up.sync(src, dest, manifest_path=manifest)
        assert "a.yaml" in [r for r, _ in conflicts]
        assert read(dest, "a.yaml") == merged

        # 情况4：记录后本地又改 -> 冲突保留，不被上游覆盖
        write(dest, "a.yaml", merged.replace("medium", "critical"))
        *_, conflicts = up.sync(src, dest, manifest_path=manifest)
        assert "a.yaml" in [r for r, _ in conflicts]
        assert "severity: critical" in read(dest, "a.yaml")

        # 逃生口：--force-upstream 完全以上游为准
        up.sync(src, dest, manifest_path=manifest, force_upstream=True)
        assert "severity: high" in read(dest, "a.yaml")
        assert os.path.exists(os.path.join(dest, "c.yaml"))
        assert not os.path.exists(os.path.join(dest, "local.yaml"))
        shutil.rmtree(td, ignore_errors=True)


# ---------------- 第三批回归：8 裸域名归一化 ----------------
def test_bare_domain_normalization():
    """裸域名/大写 scheme：host 不为空、in_scope 不恒 False、不拼错 URL。"""
    c = ScanConfig(target="example.com")
    assert c.normalized_target() == "http://example.com"
    assert c.host() == "example.com"
    assert c.in_scope("http://example.com/a") is True
    assert c.in_scope("example.com/a") is True
    assert ScanConfig(target="example.com:8080/x?A=B").normalized_target() \
        == "http://example.com:8080/x?A=B"
    assert ScanConfig(target="example.com:8080").host() == "example.com"
    # 大写 scheme/host：此前拼成 http://HTTP://EXAMPLE.COM
    up = ScanConfig(target="HTTP://EXAMPLE.COM/X")
    assert up.normalized_target() == "http://example.com/X"
    assert up.host() == "example.com"
    assert up.in_scope("HtTp://Example.Com/y") is True
    assert ScanConfig(target="//example.com/x").normalized_target() \
        == "http://example.com/x"
    assert ScanConfig(target="127.0.0.1:2375").host() == "127.0.0.1"


# ---------------- 第三批回归：9 作用域比端口 + 重定向校验 ----------------
def test_scope_compares_port():
    """scope 判定包含端口：同主机异端口默认不在作用域内。"""
    c = ScanConfig(target="http://example.com")
    assert c.in_scope("http://example.com/a") is True
    assert c.in_scope("https://example.com/a") is True       # 同主机升 https
    assert c.in_scope("http://example.com:2375/version") is False
    assert c.in_scope("http://example.com:8080/") is False
    # 服务级模块显式声明本职端口才放行
    assert c.in_scope("http://example.com:2375/version",
                      extra_ports={2375}) is True
    pinned = ScanConfig(target="http://example.com:8080")
    assert pinned.in_scope("http://example.com:8080/") is True
    assert pinned.in_scope("http://example.com/") is False
    assert pinned.in_scope("https://example.com/") is False
    # scope 条目可钉端口；不写端口只放宽主机、不放宽端口
    scoped = ScanConfig(target="http://app.example.com",
                        scope=["example.com:8443"])
    assert scoped.in_scope("https://api.example.com:8443/") is True
    assert scoped.in_scope("https://api.example.com/") is False
    scoped2 = ScanConfig(target="http://app.example.com", scope=["example.com"])
    assert scoped2.in_scope("http://api.example.com/") is True
    assert scoped2.in_scope("http://api.example.com:2375/") is False
    assert scoped2.in_scope("ftp://api.example.com/") is False


def _scanner_with_fake_session(cfg, handler):
    """构造 BaseScanner 并把线程会话换成记录型 fake（无网络）。"""
    from core.result import ScanResult
    from core.scanner import BaseScanner, ScanContext
    ctx = ScanContext(cfg, ScanResult(cfg.normalized_target(),
                                      min_severity="low"))
    scanner = BaseScanner(ctx)
    calls = []

    class FakeSession:
        def request(self, method, url, **kw):
            calls.append((method, url, kw))
            return handler(method, url, kw)

    scanner.thread_session = lambda: FakeSession()
    return ctx, scanner, calls


def test_redirect_out_of_scope_not_followed():
    """重定向逐跳校验：跳出作用域/异端口不跟随，作用域内正常跟随。"""
    def resp(status, location=None, text="ok"):
        r = _FakeResp(status, text)
        r.headers = {"Location": location} if location else {}
        return r

    cfg = ScanConfig(target="http://example.com", retries=0,
                     min_severity="low")
    # 302 到作用域外主机：此前 requests 自动跟随并带 Cookie 请求
    ctx, scanner, calls = _scanner_with_fake_session(
        cfg, lambda m, u, kw: resp(302, "http://evil.com/steal"))
    try:
        r = scanner.get("http://example.com/redir")
        assert r.status_code == 302
        assert [u for _, u, _ in calls] == ["http://example.com/redir"]
        assert all(kw.get("allow_redirects") is False for _, _, kw in calls)
    finally:
        ctx.close()

    # 302 到同主机异端口（docker API）：同样不跟随
    ctx, scanner, calls = _scanner_with_fake_session(
        cfg, lambda m, u, kw: resp(302, "http://example.com:2375/version"))
    try:
        assert scanner.get("http://example.com/redir").status_code == 302
        assert len(calls) == 1
    finally:
        ctx.close()

    # 作用域内重定向（http->https 同主机）正常跟随并记录 history
    def handler(method, url, kw):
        if url.endswith("/redir"):
            return resp(302, "https://example.com/next")
        return resp(200, text="landed")
    ctx, scanner, calls = _scanner_with_fake_session(cfg, handler)
    try:
        r = scanner.get("http://example.com/redir")
        assert r.status_code == 200 and r.text == "landed"
        assert [u for _, u, _ in calls] == ["http://example.com/redir",
                                            "https://example.com/next"]
        assert len(r.history) == 1
        # POST 302 按惯例改 GET 并丢弃请求体
        calls.clear()
        r = scanner.post("http://example.com/redir", data={"a": "1"})
        assert r.status_code == 200
        assert calls[1][0] == "GET" and "data" not in calls[1][2]
    finally:
        ctx.close()

    # 跨主机（scope 内子域）跳转剥掉显式 Authorization/Cookie 头
    cfg2 = ScanConfig(target="http://app.example.com", retries=0,
                      min_severity="low", scope=["example.com"])
    def handler2(method, url, kw):
        if "app." in url:
            return resp(302, "http://api.example.com/next")
        return resp(200)
    ctx, scanner, calls = _scanner_with_fake_session(cfg2, handler2)
    try:
        scanner.get("http://app.example.com/redir",
                    headers={"Authorization": "Bearer secret",
                             "Cookie": "sid=secret", "X-Ok": "1"})
        sent = calls[1][2].get("headers") or {}
        assert "Authorization" not in sent and "Cookie" not in sent
        assert sent.get("X-Ok") == "1"
    finally:
        ctx.close()


# ---------------- 第三批回归：10 配置出错报错停扫 ----------------
def test_config_error_stops_scan():
    """配置文件出错必须报错停扫；proxy 口令含 % 不再插值异常。"""
    import os
    import tempfile
    from core.configfile import load_config_file

    def load(text):
        p = tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False,
                                        encoding="utf-8")
        p.write(text); p.close()
        try:
            return load_config_file(p.name)
        finally:
            os.unlink(p.name)

    # proxy 口令含 %：原样读入，不抛 InterpolationSyntaxError
    cfg = load("[scanner]\nproxy = http://user:p%40ss%zz@127.0.0.1:8080\n")
    assert cfg["proxy"] == "http://user:p%40ss%zz@127.0.0.1:8080"
    # 未知键（拼写错误）/未知段/坏类型：一律报错，不静默用默认值
    for bad in ("[scanner]\nproxxy = http://127.0.0.1:8080\n",
                "[other]\nthreads = 5\n",
                "[scanner]\nthreads = abc\n"):
        try:
            load(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"坏配置未报错: {bad!r}")

    # main.build_config：--config 出错 -> SystemExit(2)，不继续扫
    import main as cli
    p = tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False,
                                    encoding="utf-8")
    p.write("[scanner]\nthreads = abc\n"); p.close()
    old_argv = sys.argv
    try:
        sys.argv = ["main.py", "http://example.com", "--config", p.name, "-y"]
        args = cli.parse_args()
        try:
            cli.build_config(args, args.target)
        except SystemExit as e:
            assert e.code == 2
        else:
            raise AssertionError("配置出错未停扫")
        # 合法配置（含 % 口令）正常生效
        with open(p.name, "w", encoding="utf-8") as fh:
            fh.write("[scanner]\nproxy = http://user:p%40ss@127.0.0.1:8080\n")
        cfg2 = cli.build_config(args, args.target)
        assert cfg2.proxy == "http://user:p%40ss@127.0.0.1:8080"
    finally:
        sys.argv = old_argv
        os.unlink(p.name)


# ---------------- 第三批回归：11 批量异常隔离 ----------------
def test_batch_isolates_failures_and_dedupes():
    """单目标异常不拖垮整批；重复目标只扫一次、不覆盖。"""
    import core.batch as batch
    from core.result import ScanResult

    seen = []
    orig = batch.run_scan

    def fake_run_scan(cfg, verbose=False):
        seen.append(cfg.target)
        if "bad" in cfg.target:
            raise RuntimeError("boom")
        res = ScanResult(cfg.normalized_target(), min_severity="low")
        res.add("信息泄露", "LOW", "x", url=cfg.normalized_target())
        return res

    batch.run_scan = fake_run_scan
    try:
        base = ScanConfig(target="http://good.example", retries=0)
        results = batch.run_batch(
            base,
            ["http://good.example", "HTTP://GOOD.EXAMPLE/",
             "good.example", "http://bad.example"],
            concurrency=2)
    finally:
        batch.run_scan = orig
    assert len(results) == 2                       # 重复目标已去重
    assert len(seen) == 2                          # 只真扫了两次
    good = results["http://good.example"]
    assert good.error is None and len(good.findings) == 1
    bad = results["http://bad.example"]
    assert bad.error and "boom" in bad.error       # 失败有交代、不抛整批
    assert batch.dedupe_targets(["a.example", "http://A.EXAMPLE/"]) \
        == ["a.example"]


# ---------------- 第三批回归：12 未授权匿名对照 ----------------
def test_anonymous_probes_strip_credentials():
    """未授权探针走匿名会话：配置 Cookie/Authorization/自定义头全剥；
    显式探针头（JWT 伪造 token）保留。"""
    from core.result import ScanResult
    from core.scanner import BaseScanner, ScanContext, build_anon_session

    cfg = ScanConfig(
        target="http://127.0.0.1", retries=0, min_severity="low",
        exploit=False,
        cookies={"session": "SECRETCOOKIE"},
        headers={"Authorization": "Bearer SECRETTOKEN",
                 "X-Api-Key": "SECRETKEY"})
    anon = build_anon_session(cfg)
    assert list(anon.cookies) == []
    lowered = {k.lower() for k in anon.headers}
    assert "authorization" not in lowered and "x-api-key" not in lowered
    assert "user-agent" in lowered

    ctx = ScanContext(cfg, ScanResult("http://127.0.0.1",
                                      min_severity="low"))
    try:
        sent = []
        sess = ctx.anon_thread_session()

        def fake_request(method, url, **kw):
            sent.append((method, url, kw,
                         dict(sess.headers), list(sess.cookies)))
            def resp(status, text="", json_data=None):
                r = _FakeResp(status, text, json_data)
                r.url = url
                return r
            if "_cat/indices" in url:
                return resp(200, "[]", [{"index": "users"}])
            if "_cluster/health" in url:
                return resp(200, "{}", {"version": "7.0"})
            if "/actuator/env" in url:
                return resp(200, '{"propertySources":[]}')
            if url.endswith("/version"):
                return resp(200, "{}", {"Version": "24.0",
                                             "ApiVersion": "1.43"})
            return resp(404, "")
        sess.request = fake_request

        # ES：匿名成功才报未授权 CRITICAL，且请求确实没带凭据
        from modules.es_exploit import ElasticsearchExploitScanner
        ElasticsearchExploitScanner(ctx).run()
        assert any("Elasticsearch" in f.detail and f.severity == "CRITICAL"
                   for f in ctx.result.findings)
        # CMS actuator：同理匿名
        from modules.cms import CMSScanner
        CMSScanner(ctx)._actuator()
        assert any("Actuator" in f.detail for f in ctx.result.findings)
        # Docker：服务端口经 scope_ports 放行，仍是匿名请求
        from modules.docker_exploit import DockerScanner
        docker = DockerScanner(ctx)
        assert docker._json("http://127.0.0.1:2375/version")["Version"] \
            == "24.0"
        # 普通请求到异端口仍被作用域拦截（不发包）
        before = len(sent)
        assert BaseScanner(ctx).get("http://127.0.0.1:2375/version") is None
        assert len(sent) == before

        for _m, _u, _kw, headers, cookies in sent:
            assert cookies == []
            assert not any(k.lower() in ("authorization", "x-api-key",
                                         "cookie") for k in headers)

        # JWT 匿名对照：基线无 Authorization，伪造变体显式头保留
        cfg.exploit = True
        from modules.jwt_check import JWTScanner
        jwt = JWTScanner(ctx)
        sent.clear()
        jwt._anon_get("http://127.0.0.1/me")
        base_headers = sent[-1][2].get("headers") or {}
        assert not any(k.lower() in ("authorization", "cookie")
                       for k in base_headers)
        jwt._anon_get("http://127.0.0.1/me",
                      headers={"Authorization": "Bearer forged"})
        assert sent[-1][2]["headers"]["Authorization"] == "Bearer forged"
        assert list(sess.cookies) == []
    finally:
        ctx.close()


# ---------------- 第三批回归：13 payload 编码分层 ----------------
def test_payload_single_layer_encoding():
    """预编码 payload 单层上 wire：%0d%0a/%2f 不变 %250d/%252f；
    双重编码变体 wire 即 %252f，不升成三重。"""
    from utils.http import Raw, build_url, encode_form
    from modules.crlf import PAYLOADS as CRLF_PAYLOADS
    from modules.traversal import TRAVERSALS
    from modules.lfi import LFI_PAYLOADS, build_cmd_payloads

    assert build_url("http://h/x", {"q": Raw("%0d%0awvscrlf: 1")}) \
        == "http://h/x?q=%0d%0awvscrlf: 1"
    assert build_url("http://h/x", {"q": "%0d%0a"}) \
        == "http://h/x?q=%250d%250a"          # 普通值照常编码
    assert encode_form({"q": Raw("..%2f..%252f")}) == "q=..%2f..%252f"

    for payload in CRLF_PAYLOADS:
        url = build_url("http://h/x", {"q": payload})
        assert "%250" not in url and "%2525" not in url, url
        assert "%0d%0a" in url.lower() or "%0a" in url.lower() \
            or "%e5%98%8a" in url.lower(), url
    for payload in TRAVERSALS + LFI_PAYLOADS:
        url = build_url("http://h/x", {"q": payload})
        assert "%25252" not in url and "%2500" not in url, url
        body = encode_form({"q": payload})
        assert "%25252" not in body and "%2500" not in body, body
    # 双重编码变体保持双重（wire %252f），单编码变体保持单层（wire %2f）
    assert any("%252f" in build_url("http://h/x", {"q": p}).lower()
               for p in TRAVERSALS)
    assert any("..%2f" in build_url("http://h/x", {"q": p}).lower()
               for p in TRAVERSALS)
    # 命令注入 %0a 变体
    assert any(build_url("http://h/x", {"q": p}).endswith("q=%0aid")
               for p in build_cmd_payloads("id"))

    # POST 路径同样单层：CRLF 模块 POST 体里是 %0d%0a 而非 %250d%250a
    from modules.crlf import CRLFScanner
    from core.result import ScanResult
    from core.scanner import ScanContext
    cfg = ScanConfig(target="http://127.0.0.1", retries=0,
                     min_severity="low")
    ctx = ScanContext(cfg, ScanResult("http://127.0.0.1",
                                      min_severity="low"))
    try:
        scanner = CRLFScanner(ctx)
        bodies = []
        scanner.post = lambda url, data=None, **kw: \
            bodies.append(data) or _FakeResp(200, "")
        scanner._test(("http://127.0.0.1/x", "POST", {"q": "1"}, "q"))
        assert bodies and "%0d%0a" in bodies[0].lower()
        assert "%250d" not in bodies[0].lower()
    finally:
        ctx.close()


# ---------------- 第三批回归：14 matcher 判值 ----------------
def test_matcher_header_values_and_unknown():
    """header matcher 判值；未知类型/空判据恒 False（negative 不翻转）。"""
    from core.template_engine import TemplateRunner

    class FakeResp:
        def __init__(self, status=200, text="", headers=None):
            self.status_code = status
            self.text = text
            self.headers = headers or {}
            self.content = text.encode()

    tr = TemplateRunner(None, [])
    asp = FakeResp(headers={"X-Powered-By": "ASP.NET"})
    php = FakeResp(headers={"X-Powered-By": "PHP/8.1"})
    # 仅判存在（旧写法）仍可用
    assert tr._match({"type": "header", "headers": ["x-powered-by"]},
                     asp) is True
    # 带 values 必须判值：ASP.NET 不能命中 PHP 模板
    m = {"type": "header", "headers": ["X-Powered-By"], "values": ["PHP"]}
    assert tr._match(m, asp) is False
    assert tr._match(m, php) is True
    # dict / 单数写法 / 大小写不敏感
    assert tr._match({"type": "header",
                      "headers": {"X-Powered-By": "PHP"}}, asp) is False
    assert tr._match({"type": "header", "header": "X-Powered-By",
                      "value": "php", "case-insensitive": True},
                     php) is True
    assert tr._match({"type": "header", "values": ["PHP"]}, php) is True
    assert tr._match({"type": "header", "values": ["PHP"]}, asp) is False
    # 未知类型 + negative 此前恒 True
    assert tr._match({"type": "xpath", "negative": True}, php) is False
    assert tr._match({"type": "nope"}, php) is False
    assert tr._match({"negative": True}, php) is False
    # 空判据 + condition:and 此前 all([])=True
    assert tr._match({"type": "word", "words": [],
                      "condition": "and"}, php) is False
    assert tr._match({"type": "regex", "regex": [],
                      "condition": "and", "negative": True}, php) is False
    assert tr._match({"type": "header"}, php) is False
    # 合法 negative 仍工作；size matcher 真实判长
    assert tr._match({"type": "word", "words": ["zzz"],
                      "negative": True}, FakeResp(text="hi")) is True
    assert tr._match({"type": "size", "size": [2]},
                     FakeResp(text="hi")) is True
    assert tr._match({"type": "size", "size": [3]},
                     FakeResp(text="hi")) is False

    # poc_engine 同一套规则
    from core.poc_engine import PocRunner

    class FakeScanner:
        config = ScanConfig(target="http://127.0.0.1")
    runner = PocRunner(FakeScanner(), [])
    assert runner._match_one(m, asp, {}, 0) is False
    assert runner._match_one(m, php, {}, 0) is True
    assert runner._match_one({"type": "xpath", "negative": True},
                             php, {}, 0) is False
    assert runner._match_one({"type": "word", "words": [],
                              "condition": "and"}, php, {}, 0) is False



# ---------------- 第四批回归：15 基线签名 / SSTI 随机大数 ----------------
def _module_with_fake(cls, cfg, handler):
    """构造模块扫描器，普通/匿名会话都换成记录型 fake（无网络）。"""
    from core.result import ScanResult
    from core.scanner import ScanContext
    ctx = ScanContext(cfg, ScanResult(cfg.normalized_target(),
                                      min_severity="low"))
    scanner = cls(ctx)
    calls = []

    class FakeSession:
        def request(self, method, url, **kw):
            calls.append((method, url, kw))
            resp = handler(method, url, kw)
            if resp is not None and not getattr(resp, "url", None):
                resp.url = url
            return resp

    scanner.thread_session = lambda: FakeSession()
    ctx.anon_thread_session = lambda: FakeSession()
    return ctx, scanner, calls


def _q(url, name):
    from urllib.parse import parse_qs, urlparse
    return parse_qs(urlparse(url).query).get(name, [""])[0]


def test_baseline_signatures_no_false_positive():
    """基线本就带关键词/49 时不报（此前无基线即报 HIGH/CRITICAL）。"""
    from modules.ldap_xpath import LDAPInjectionScanner
    from modules.nosqli import NoSQLiScanner
    from modules.prototype import ELInjectionScanner
    from modules.sqli import SQLiScanner
    from modules.ssi import SSIScanner
    from modules.xss import XSSScanner

    cfg = ScanConfig(target="http://example.com", retries=0,
                     min_severity="low")
    cases = [
        # (模块类, 目标元组, 基线/探针恒定正文)
        (SQLiScanner, ("http://example.com/a", "GET", {"id": "1"}, "id"),
         "You have an error in your SQL syntax (文档示例)"),
        (LDAPInjectionScanner,
         ("http://example.com/a", "GET", {"user": "alice"}, "user"),
         "LDAP: error code 32 说明页 protocol error"),
        (NoSQLiScanner, ("http://example.com/a", "GET", {"q": "x"}, "q"),
         "MongoError 处理指南 unexpected token"),
        (SSIScanner, ("http://example.com/a", "GET", {"q": "x"}, "q"),
         "DOCUMENT_ROOT SERVER_NAME SERVER_SOFTWARE 配置说明"),
        (XSSScanner, ("http://example.com/a", "GET", {"q": "x"}, "q"),
         "共 49 件商品，价格 49 元"),
        (ELInjectionScanner,
         ("http://example.com/a", "GET", {"q": "x"}, "q"),
         "共 49 件商品"),
    ]
    for cls, target, body in cases:
        ctx, scanner, _calls = _module_with_fake(
            cls, cfg, lambda m, u, kw, b=body: _FakeResp(200, b))
        try:
            if cls is SQLiScanner:
                assert scanner._error_based(*target) is False
            elif cls is XSSScanner:
                assert scanner._test_param(target) is None
            else:
                assert scanner._test(target) is None, cls.__name__
            assert ctx.result.findings == [], (
                cls.__name__, [f.detail for f in ctx.result.findings])
        finally:
            ctx.close()


def test_baseline_signatures_positive():
    """基线干净、探针新触发签名/随机乘法求值时仍报（不漏报）。"""
    import re as _re
    from modules.ldap_xpath import LDAPInjectionScanner
    from modules.nosqli import NoSQLiScanner
    from modules.prototype import ELInjectionScanner
    from modules.sqli import SQLiScanner
    from modules.ssi import SSIScanner
    from modules.xss import XSSScanner

    cfg = ScanConfig(target="http://example.com", retries=0,
                     min_severity="low")

    def arith(body_template):
        def handler(method, url, kw):
            q = _q(url, "q")
            m = _re.search(r"(\d{4})\*(\d{4})", q)
            if m and body_template in q:
                return _FakeResp(200, f"result {int(m[1]) * int(m[2])}")
            return _FakeResp(200, "clean page")
        return handler

    cases = [
        (SQLiScanner, ("http://example.com/a", "GET", {"id": "1"}, "id"),
         lambda m, u, kw: _FakeResp(
             200, "You have an error in your SQL syntax"
             if "'" in _q(u, "id") else "clean")),
        (LDAPInjectionScanner,
         ("http://example.com/a", "GET", {"user": "alice"}, "user"),
         lambda m, u, kw: _FakeResp(
             200, "LDAP: error code 49"
             if "*" in _q(u, "user") else "clean")),
        (NoSQLiScanner, ("http://example.com/a", "GET", {"q": "x"}, "q"),
         lambda m, u, kw: _FakeResp(
             200, "MongoServerError: bad"
             if "$" in u or "%5B" in u else "clean")),
        (SSIScanner, ("http://example.com/a", "GET", {"q": "x"}, "q"),
         lambda m, u, kw: _FakeResp(
             200, "DOCUMENT_ROOT=/var/www SERVER_NAME=example.com"
             if "printenv" in _q(u, "q") else "clean")),
        (XSSScanner, ("http://example.com/a", "GET", {"q": "x"}, "q"),
         arith("{{")),
        (ELInjectionScanner,
         ("http://example.com/a", "GET", {"q": "x"}, "q"),
         arith("${")),
    ]
    for cls, target, handler in cases:
        ctx, scanner, _calls = _module_with_fake(cls, cfg, handler)
        try:
            if cls is SQLiScanner:
                assert scanner._error_based(*target) is True
            elif cls is XSSScanner:
                assert scanner._test_param(target) is not None
            else:
                assert scanner._test(target) is not None, cls.__name__
            assert ctx.result.findings, cls.__name__
        finally:
            ctx.close()

    # 随机大数助手：乘积在基线/探针回显时不确认
    from core.baseline import confirm_arith, random_product
    a, b, prod = random_product()
    assert a >= 1000 and b >= 1000 and prod == a * b
    assert confirm_arith(lambda p: "49", lambda x, y: f"{{{{{x}*{y}}}}}",
                         baseline="49") is None
    assert confirm_arith(lambda p: p, lambda x, y: f"{{{{{x}*{y}}}}}",
                         baseline="") is None     # 原样回显不算求值


def test_passive_endpoint_signatures_tightened():
    """apidocs/cms/takeover/misconfig：SPA 兜底/泛化文案不报，强签名报。"""
    from modules.apidocs import APIDocsScanner
    from modules.cms import CMSScanner
    from modules.misconfig import MisconfigScanner
    from modules.takeover import match_takeover

    cfg = ScanConfig(target="http://example.com", retries=0,
                     min_severity="low")
    spa = ('<html><title>App</title>swagger redoc graphiql '
           '{"errors":[],"data":{},"status":"ok","slug":"x"}</html>')
    ctx, scanner, _ = _module_with_fake(
        APIDocsScanner, cfg, lambda m, u, kw: _FakeResp(200, spa))
    try:
        for entry in __import__("modules.apidocs", fromlist=["x"]).API_ENDPOINTS:
            assert scanner._check(entry) is None, entry[0]
        assert ctx.result.findings == []
    finally:
        ctx.close()

    ctx, scanner, _ = _module_with_fake(
        APIDocsScanner, cfg,
        lambda m, u, kw: _FakeResp(
            200, '{"openapi":"3.0.0","paths":{"/a":{}}}'))
    try:
        entry = [e for e in __import__(
            "modules.apidocs", fromlist=["x"]).API_ENDPOINTS
            if e[0] == "/openapi.json"][0]
        assert scanner._check(entry) == "/openapi.json"
    finally:
        ctx.close()

    # CMS：SPA 兜底页不报 Joomla 配置泄露；真配置备份才报
    ctx, scanner, _ = _module_with_fake(
        CMSScanner, cfg, lambda m, u, kw: _FakeResp(200, spa))
    try:
        scanner._joomla()
        scanner._actuator()
        scanner._wordpress()
        assert ctx.result.findings == []
    finally:
        ctx.close()

    def cms_handler(method, url, kw):
        if "configuration.php" in url:
            return _FakeResp(200, "<?php class JConfig { public $db='x'; }")
        if url.endswith("/health"):
            return _FakeResp(200, '{"status":"ok"}')
        return _FakeResp(404, "")

    ctx, scanner, _ = _module_with_fake(CMSScanner, cfg, cms_handler)
    try:
        scanner._joomla()
        scanner._actuator()
        assert any("configuration.php" in f.detail
                   for f in ctx.result.findings)
        assert not any("Actuator" in f.detail
                       for f in ctx.result.findings)
    finally:
        ctx.close()

    # takeover：200 正常页泛化文案不报，404 错误页才报；专有签名不限状态
    assert match_takeover(200, "project not found 帮助页") is None
    assert match_takeover(404, "project not found") == "Surge.sh"
    assert match_takeover(200, "NoSuchBucket") == "Amazon S3"
    assert match_takeover(200, "Repository not found") is None

    # misconfig：标题带 Error / 教程里的 DEBUG=True 不报；堆栈才报
    ctx, scanner, _ = _module_with_fake(
        MisconfigScanner, cfg, lambda m, u, kw: _FakeResp(200, "x"))
    try:
        scanner._error_disclosure(_FakeResp(
            200, "<title>Error 教程</title> DEBUG = True 的写法"))
        scanner._dir_listing(_FakeResp(
            200, "<title>Index of / 文章</title>正文"))
        assert ctx.result.findings == []
        scanner._error_disclosure(_FakeResp(
            200, "Traceback (most recent call last): File x"))
        scanner._dir_listing(_FakeResp(
            200, "<title>Index of /</title><a href='../'>Parent Directory</a>"))
        assert len(ctx.result.findings) == 2
    finally:
        ctx.close()


# ---------------- 第四批回归：16 参数校验 ----------------
def test_param_validation():
    """负数/极大/NaN 参数与 --skip 写错名一律报错停扫。"""
    import contextlib
    import io
    import main as cli
    from core.batch import run_batch
    from core.config import (ConfigError, validate_config,
                             validate_concurrency)
    from core.configfile import load_config_file

    old_argv = sys.argv
    try:
        for argv in (["--timeout", "-5"], ["--timeout", "0"],
                     ["--timeout", "nan"], ["--delay", "-1"],
                     ["--jitter", "-1"], ["--rate", "-10"],
                     ["--max-urls", "-3"], ["--max-depth", "-1"],
                     ["--max-requests", "-1"],
                     ["--threads", "0"], ["--threads", "-5"],
                     ["--retries", "-1"],
                     ["--parallel-workers", "100000"],
                     ["--max-combos", "-1"], ["--max-endpoints", "0"],
                     ["--dump-limit", "-1"], ["--concurrency", "100000"],
                     ["--concurrency", "0"], ["--concurrency", "-2"],
                     ["--gen-port", "99999"]):
            sys.argv = ["main.py", "http://example.com"] + argv
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    cli.parse_args()
            except SystemExit as e:
                assert e.code == 2, argv
            else:
                raise AssertionError(f"坏参数未报错: {argv}")

        # --skip 写错名报错并给候选；逗号写法可用
        sys.argv = ["main.py", "http://example.com", "--skip", "sqlli"]
        args = cli.parse_args()
        try:
            cli.build_config(args, args.target)
        except SystemExit as e:
            assert e.code == 2
        else:
            raise AssertionError("--skip 写错名未报错")
        sys.argv = ["main.py", "http://example.com",
                    "--skip", "sqli,xss", "--skip", "ports"]
        args = cli.parse_args()
        assert cli.build_config(args, args.target).skip == {
            "sqli", "xss", "ports"}
    finally:
        sys.argv = old_argv

    # 配置文件：极大值/NaN 同样报错
    import tempfile
    for text in ("[scanner]\nthreads = 0\n",
                 "[scanner]\ntimeout = nan\n",
                 "[scanner]\ndelay = -1\n",
                 "[scanner]\nrate = inf\n"):
        p = tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False)
        p.write(text); p.close()
        try:
            load_config_file(p.name)
        except ValueError:
            pass
        else:
            raise AssertionError(f"坏配置未报错: {text!r}")
        finally:
            os.unlink(p.name)

    # 程序化入口：validate_config / run_batch 并发
    for kw in ({"timeout": -1}, {"delay": -0.5}, {"rate": -1},
               {"max_urls": 0}, {"threads": 0}):
        try:
            validate_config(ScanConfig("http://x", **kw))
        except ConfigError:
            pass
        else:
            raise AssertionError(f"validate_config 未报错: {kw}")
    # threads 无上限：CLI / 配置文件 / 程序化入口大值均放行
    validate_config(ScanConfig("http://x", threads=100000))
    sys.argv = ["main.py", "http://example.com", "--threads", "99999"]
    try:
        assert cli.parse_args().threads == 99999
    finally:
        sys.argv = old_argv
    p = tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False)
    p.write("[scanner]\nthreads = 99999\n"); p.close()
    try:
        assert load_config_file(p.name)["threads"] == 99999
    finally:
        os.unlink(p.name)
    assert validate_concurrency(3) == 3
    try:
        run_batch(ScanConfig("http://x"), ["http://x"], concurrency=100000)
    except ConfigError:
        pass
    else:
        raise AssertionError("run_batch 极大并发未报错")


# ---------------- 第四批回归：17 指纹 CVE 版本区间 ----------------
def test_cve_version_ranges():
    """Apache 只报 2.4.49/50；各 CVE 按真实影响区间，残缺版本不报。"""
    from modules.cve_version import rules_for
    from modules.fingerprint import Fingerprinter

    assert not rules_for("Apache", "2.4.48")
    assert rules_for("Apache", "2.4.49")
    assert rules_for("Apache", "2.4.50")
    assert not rules_for("Apache", "2.4.51")
    assert not rules_for("Apache", "2")          # 残缺版本不报
    assert rules_for("nginx", "1.20.0")
    assert not rules_for("nginx", "1.20.1")
    assert not rules_for("nginx", "0.6.17")
    assert rules_for("Tomcat", "9.0.30")
    assert not rules_for("Tomcat", "9.0.31")
    assert rules_for("Tomcat", "8.5.50")
    assert not rules_for("Tomcat", "8.5.51")
    assert rules_for("jQuery", "3.4.1")
    assert not rules_for("jQuery", "3.5.0")
    assert rules_for("Bootstrap", "4.3.0")
    assert not rules_for("Bootstrap", "4.3.1")
    assert not rules_for("Bootstrap", "5.3.0")

    # 指纹版本提取：jQuery/Bootstrap 从资源路径取；generator 不串名
    assert Fingerprinter._version_for(
        "jQuery", "前端库", {}, "",
        '<script src="/js/jquery-3.4.1.min.js">') == "3.4.1"
    assert Fingerprinter._version_for(
        "Bootstrap", "前端库", {}, "",
        "/bootstrap/4.3.0/css/bootstrap.min.css") == "4.3.0"
    assert Fingerprinter._version_for(
        "WordPress", "CMS", {}, "Drupal 9.5.0", "") == ""
    assert Fingerprinter._version_for(
        "WordPress", "CMS", {}, "WordPress 6.4.2", "") == "6.4.2"


# ---------------- 第四批回归：18 --redact 脱敏补全 ----------------
def test_redact_json_and_friends():
    """JSON/XML/multipart/JWT/URL 口令等都脱；不加 --redact 原样。"""
    from core import evidence
    from core.result import ScanResult
    from utils.report import _redact_text
    import main as cli

    secrets = ["hunter2secret", "AKSECRET123", "xmlsecret", "formsecret",
               "bearersecret123", "urlsecret", "querysecret",
               "cookiesecret", "headerkeysecret", "multipartsecret"]
    blob = (
        '{"password": "hunter2secret", "api_key": "AKSECRET123", '
        '"token": 123456}\n'
        "<user><password>xmlsecret</password></user>\n"
        "username=a&password=formsecret&next=/\n"
        "Authorization: Bearer bearersecret123\n"
        "https://admin:urlsecret@example.com/x?token=querysecret\n"
        "Cookie: sid=cookiesecret\nX-Api-Key: headerkeysecret\n"
        'Content-Disposition: form-data; name="password"\n\n'
        "multipartsecret\n--boundary\n"
        "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart")
    for fn in (evidence.redact, _redact_text):
        out = fn(blob)
        for secret in secrets:
            assert secret not in out, (fn.__name__, secret, out)
        assert '"password": "***"' in out
    # 非敏感字段不误伤
    assert "author=john" in evidence.redact("author=john tokenizer=bert")

    # 报告层：detail/url/报文全脱，关闭时原样，还原后不影响原结果
    r = ScanResult("http://example.com", min_severity="low")
    r.add("敏感信息泄露", "HIGH", "password=detailsecret",
          evidence='{"password": "hunter2secret"}',
          url="http://example.com/x?token=querysecret",
          http_request="GET / HTTP/1.1\nCookie: sid=cookiesecret",
          http_response='{"api_key": "AKSECRET123"}')
    assert cli._redact_findings(r, enabled=False) == []
    assert "detailsecret" in r.findings[0].detail   # 默认不脱敏
    saved = cli._redact_findings(r, enabled=True)
    f = r.findings[0]
    for secret in ("detailsecret", "hunter2secret", "querysecret",
                   "cookiesecret", "AKSECRET123"):
        assert secret not in (f.detail + f.evidence + f.url
                              + f.http_request + f.http_response)
    cli._restore_findings(saved)
    assert "detailsecret" in r.findings[0].detail


# ---------------- 第四批回归：19 证据只附同请求 ----------------
def test_evidence_only_same_request():
    """不回落忽略查询串/同主机最近请求；同 URL 才附报文。"""
    from core import evidence
    from core.scanner import BaseScanner

    store = evidence.EvidenceStore(limit=20)
    store.record("GET", "http://t/a?x=1", "REQ-A", "RESP-A")
    store.record("GET", "http://t/b", "REQ-B", "RESP-B")
    assert store.get("http://t/a?x=1") == ("REQ-A", "RESP-A")
    assert store.get("http://t/a?x=2") == ("", "")   # 不同查询串
    assert store.get("http://t/a") == ("", "")       # 不忽略查询串
    assert store.get("http://t/other") == ("", "")   # 不回落同主机
    assert store.get("http://t/b", method="POST") == ("", "")

    cfg = ScanConfig(target="http://example.com", retries=0,
                     min_severity="low")
    ctx, scanner, _calls = _scanner_with_fake_session(
        cfg, lambda m, u, kw: _FakeResp(200, "landed-body"))
    try:
        scanner.get("http://example.com/deep?x=1")
        # 用 target 上报：不能把 /deep 的报文张冠李戴附上去
        assert scanner.add("信息泄露", "LOW", "d1",
                           url="http://example.com")
        assert ctx.result.findings[-1].http_response == ""
        assert scanner.add("信息泄露", "LOW", "d2",
                           url="http://example.com/deep?x=1")
        assert "landed-body" in ctx.result.findings[-1].http_response
    finally:
        ctx.close()


# ---------------- 第四批回归：20 OOB 唯一 token ----------------
def test_oob_unique_token_dedupe_close():
    """每目标唯一 token 关联、hits 不重复计数、监听真正关闭。"""
    import urllib.request
    from core.oob import build_oob
    from core.result import ScanResult
    from core.scanner import ScanContext

    cfg = ScanConfig("http://127.0.0.1", oob_listen="127.0.0.1:0")
    oob = build_oob(cfg)
    other = build_oob(cfg)
    try:
        assert oob.usable() and oob.token != other.token
        t1 = oob.register("log4shell", "http://127.0.0.1")
        t2 = oob.register("ssrf", "http://127.0.0.1")
        assert t1 != t2 and t1.startswith(oob.token)
        url = oob.callback_url(t1)
        assert t1 in url
        urllib.request.urlopen(url, timeout=3).read()
        urllib.request.urlopen(url, timeout=3).read()   # 同源重试
        urllib.request.urlopen(f"http://{oob.domain}/random-scan",
                               timeout=3).read()
        hits = oob.hits(token=t1)
        assert len(hits) == 1                            # 不重复计数
        assert hits[0]["label"] == "log4shell"
        assert hits[0]["associated"] is True
        assert oob.hits(token=t2) == []                  # 不串 token
        assert len(oob.hits()) == 2                      # 含未关联一条
        # 远程轮询同批记录重复返回也不重复计数
        item = {"id": "hit-1", "path": f"/{t2}"}
        assert oob._add_hits([item, dict(item)]) == 1
        assert oob._add_hits([dict(item)]) == 0
        assert len(oob.hits(token=t2)) == 1
    finally:
        domain = oob.domain
        oob.close()
        oob.close()                                      # 幂等
        other.close()
    assert oob.usable() is False
    assert len(oob.hits(token=t1)) == 1                  # 关后仍可查
    try:
        urllib.request.urlopen(f"http://{domain}/", timeout=2)
    except Exception:
        pass
    else:
        raise AssertionError("OOB 监听未关闭")

    # ScanContext.close() 连带关 OOB 监听
    ctx = ScanContext(cfg, ScanResult("http://127.0.0.1",
                                      min_severity="low"))
    assert ctx.oob.usable()
    ctx.close()
    assert ctx.oob.usable() is False


# ---------------- 第三批残留：login / sqli _fresh_req 重定向 ----------------
def test_login_and_fresh_req_scoped_redirect():
    """表单登录与 _fresh_req 逐跳作用域校验，不带凭据跳出作用域。"""
    from types import SimpleNamespace
    import core.login as login_mod
    import core.scanner as scanner_mod
    from modules.sqli import SQLiScanner

    cfg = ScanConfig(target="http://example.com", retries=0,
                     min_severity="low",
                     login_url="http://example.com/login",
                     login_user="alice", login_pass="wonderland")
    calls = []

    class FakeSession:
        def __init__(self, handler):
            self.handler = handler
            self.cookies = []

        def request(self, method, url, **kw):
            calls.append((method, url, kw))
            resp = self.handler(method, url, kw)
            if url.endswith("/home"):
                self.cookies = [SimpleNamespace(name="sid", value="v1")]
            return resp

        def close(self):
            pass

    def resp(status, location=None, text="ok"):
        r = _FakeResp(status, text)
        r.headers = {"Location": location} if location else {}
        return r

    orig_build = login_mod.build_session
    try:
        # 307 跳作用域外：只发首跳，口令体不外送
        calls.clear()
        login_mod.build_session = lambda c: FakeSession(
            lambda m, u, kw: resp(307, "http://evil.com/steal"))
        assert login_mod.apply_login(cfg) is False
        assert [u for _m, u, _kw in calls] == ["http://example.com/login"]
        assert all(kw.get("allow_redirects") is False
                   for _m, _u, kw in calls)

        # 作用域内 302 -> /home：跟随且拿到 Cookie
        calls.clear()
        cfg.cookies = {}
        login_mod.build_session = lambda c: FakeSession(
            lambda m, u, kw: resp(302, "/home") if u.endswith("/login")
            else resp(200, text="welcome"))
        assert login_mod.apply_login(cfg) is True
        assert [u for _m, u, _kw in calls] == [
            "http://example.com/login", "http://example.com/home"]
        assert cfg.cookies.get("sid") == "v1"
        # POST 302 改 GET 并丢弃口令体
        assert calls[1][0] == "GET" and "data" not in calls[1][2]

        # 登录地址本身在作用域外：一个请求都不发
        calls.clear()
        cfg.login_url = "http://evil.com/login"
        assert login_mod.apply_login(cfg) is False
        assert calls == []
    finally:
        login_mod.build_session = orig_build

    # sqli _fresh_req：302 跳作用域外不跟随；作用域内跟随
    ctx, scanner, _ = _module_with_fake(
        SQLiScanner, ScanConfig(target="http://example.com", retries=0,
                                min_severity="low"),
        lambda m, u, kw: _FakeResp(200, "ok"))
    orig_scanner_build = scanner_mod.build_session
    try:
        calls.clear()
        scanner_mod.build_session = lambda c: FakeSession(
            lambda m, u, kw: resp(302, "http://evil.com/x"))
        r = scanner._fresh_req("GET", "http://example.com/a", {"id": "1"})
        assert r.status_code == 302 and len(calls) == 1

        calls.clear()
        scanner_mod.build_session = lambda c: FakeSession(
            lambda m, u, kw: resp(302, "/b") if "/a" in u
            else resp(200, text="landed"))
        r = scanner._fresh_req("GET", "http://example.com/a", {"id": "1"})
        assert r.status_code == 200 and r.text == "landed"
        assert len(calls) == 2
    finally:
        scanner_mod.build_session = orig_scanner_build
        ctx.close()


# ---------------- 靶场回归：500 报错 / 转义回显 / 弱签名 / authz / passive ----
def test_lab_sqli_error500_and_union_escaped_echo():
    """报错页 500 必须检出；转义回显的 wvsu 标记不是 UNION 求值。"""
    import html as _html

    from modules.sqli import SQLiScanner

    cfg = ScanConfig(target="http://example.com", retries=0,
                     min_severity="low")
    err = ("<html><body><h1>Database error</h1><p>You have an error "
           "in your SQL syntax; check the manual that corresponds to "
           "your MySQL server version for the right syntax to use "
           "near the input at line 1</p></body></html>")

    def err_handler(method, url, kw):
        if "'" in _q(url, "id") or '"' in _q(url, "id"):
            return _FakeResp(500, err)
        return _FakeResp(200, "clean product page")

    ctx, scanner, _ = _module_with_fake(SQLiScanner, cfg, err_handler)
    try:
        assert scanner._error_based(
            "http://example.com/sqli/error", "GET", {"id": "1"},
            "id") is True
        assert any("报错注入" in f.detail for f in ctx.result.findings)
    finally:
        ctx.close()

    # 搜索页把 q 转义反射：标记串在、payload 全文不在，不能报 UNION
    def echo_handler(method, url, kw):
        q = _q(url, "q")
        return _FakeResp(200, f"<p>Results for: "
                              f"{_html.escape(q, quote=True)}</p>")

    ctx, scanner, _ = _module_with_fake(SQLiScanner, cfg, echo_handler)
    try:
        assert scanner._union_based(
            "http://example.com/safe", "GET", {"q": "hello"},
            "q") is False
        assert ctx.result.findings == []
    finally:
        ctx.close()

    # 真 UNION：只回标记串本身（无 SQL 文本），仍检出
    def union_handler(method, url, kw):
        if "wvsu1x1" in _q(url, "id"):
            return _FakeResp(200, "<td>wvsu1x1</td>")
        return _FakeResp(200, "clean")

    ctx, scanner, _ = _module_with_fake(SQLiScanner, cfg, union_handler)
    try:
        assert scanner._union_based(
            "http://example.com/a", "GET", {"id": "1"}, "id") is True
    finally:
        ctx.close()


def test_lab_misconfig_weak_sign_context():
    """MySQL 文案被文章引用不报；500/完整报错尾巴才报。"""
    from modules.misconfig import MisconfigScanner

    cfg = ScanConfig(target="http://example.com", retries=0,
                     min_severity="low")
    trap = ('<html><head><title>Error Handling Guide</title></head>'
            '<body><p>A common database message is: "You have an '
            'error in your SQL syntax; check the manual that '
            'corresponds to your MySQL server version" - this '
            'article explains how to read it.</p></body></html>')
    full = ("<html><body><h1>Database error</h1><p>You have an "
            "error in your SQL syntax; check the manual that "
            "corresponds to your MySQL server version for the "
            "right syntax to use near 'x' at line 1</p></body></html>")

    ctx, scanner, _ = _module_with_fake(
        MisconfigScanner, cfg, lambda m, u, kw: _FakeResp(200, "x"))
    try:
        scanner._error_disclosure(_FakeResp(200, trap))
        assert ctx.result.findings == []
        scanner._error_disclosure(_FakeResp(500, full))
        assert len(ctx.result.findings) == 1
    finally:
        ctx.close()

    ctx, scanner, _ = _module_with_fake(
        MisconfigScanner, cfg, lambda m, u, kw: _FakeResp(200, "x"))
    try:
        scanner._error_disclosure(_FakeResp(200, full))   # 200 完整尾巴
        assert len(ctx.result.findings) == 1
    finally:
        ctx.close()


def test_lab_authz_public_vs_unauth_and_crawler_json():
    """公开页不报越权；匿名拿敏感数据报未授权；JSON 接口进目标集。"""
    from modules.authz import AuthzScanner
    from modules.crawler import Crawler

    cfg = ScanConfig(target="http://example.com", retries=0,
                     min_severity="low",
                     auth_a="session=alice", auth_b="session=bob")
    users = ('{"data":[{"id":1,"email":"alice@lab.local",'
             '"balance":12345},{"id":2,"email":"bob@lab.local",'
             '"balance":678}]}')
    public = "<html><body>" + "public article body " * 10 + "</body></html>"

    def handler(method, url, kw):
        if "/api/users" in url:
            return _FakeResp(200, users)
        if "/account/orders" in url:
            if not kw.get("cookies"):
                return _FakeResp(401, "login required")
            return _FakeResp(200, users)
        return _FakeResp(200, public)

    ctx, scanner, _ = _module_with_fake(AuthzScanner, cfg, handler)
    try:
        scanner._hdr_a, scanner._ck_a = {}, {"session": "alice"}
        scanner._hdr_b, scanner._ck_b = {}, {"session": "bob"}
        assert scanner._check("http://example.com/trap?q=hello") is None
        assert ctx.result.findings == []          # 公开页无噪音
        assert scanner._check(
            "http://example.com/api/users?id=1") is not None
        assert any("未授权" in f.detail and f.severity == "HIGH"
                   for f in ctx.result.findings)
        assert scanner._check(
            "http://example.com/account/orders?id=1") is not None
        assert any("越权读取" in f.detail for f in ctx.result.findings)
        # 目标集含已发现 URL 与带参注入点
        ctx.add_discovered_url("http://example.com/api/users")
        ctx.add_injection_point("http://example.com/api/users",
                                "GET", {"id": "1"}, "url")
        targets = scanner._targets()
        assert any("/api/users" in t for t in targets)
    finally:
        ctx.close()

    # 爬虫：JSON 链接也要登记注入点/发现 URL（此前按 Content-Type 丢弃）
    def crawl_handler(method, url, kw):
        if "/api/users" in url:
            resp = _FakeResp(200, users)
            resp.headers = {"Content-Type": "application/json"}
            return resp
        resp = _FakeResp(200, '<a href="/api/users?id=1">users</a>')
        resp.headers = {"Content-Type": "text/html"}
        return resp

    ctx, scanner, _ = _module_with_fake(Crawler, cfg, crawl_handler)
    try:
        scanner.run()
        assert any(ip["url"].endswith("/api/users")
                   for ip in ctx.injection_points)
        assert any("/api/users" in u for u in ctx.discovered_urls)
    finally:
        ctx.close()


def test_lab_passive_no_active_probes():
    """passive：无 WAF 载荷、无猜路径、无 evil Origin/Host/Cookie 探针。"""
    from core.result import ScanResult
    from core.scanner import BaseScanner, ScanContext
    from modules.cachedeception import OAuthScanner
    from modules.cms import CMSScanner
    from modules.cors import CORSScanner
    from modules.hostheader import HostHeaderScanner
    from modules.info import InfoGatherer
    from modules.sensitive import SensitiveInfoScanner
    from modules.sourcecode import (DebugEndpointScanner,
                                    SourceDisclosureScanner)
    from modules.websocket import WebSocketScanner
    from modules.wellknown import WellKnownScanner

    cfg = ScanConfig(target="http://127.0.0.1:18099", passive=True,
                     retries=0, min_severity="low")
    ctx = ScanContext(cfg, ScanResult(cfg.normalized_target(),
                                      min_severity="low"))
    calls = []

    class FakeSession:
        def request(self, method, url, **kw):
            calls.append((method, url, kw))
            resp = _FakeResp(200, "<html><title>home</title>ok</html>")
            resp.headers = {"Content-Type": "text/html"}
            resp.url = url
            return resp

    try:
        for cls in (InfoGatherer, HostHeaderScanner, CORSScanner,
                    SensitiveInfoScanner, WellKnownScanner,
                    SourceDisclosureScanner, DebugEndpointScanner,
                    CMSScanner, OAuthScanner, WebSocketScanner):
            scanner = cls(ctx)
            scanner.thread_session = lambda: FakeSession()
            scanner.run()
        # 只允许抓种子/基线本身：猜测路径一个都不能出现
        urls = [u for _, u, _ in calls]
        assert urls and all(
            u.rstrip("/") == "http://127.0.0.1:18099" for u in urls), urls
        for _, url, kw in calls:
            assert "script" not in url and "%27" not in url
            hdrs = {str(k).lower(): str(v)
                    for k, v in (kw.get("headers") or {}).items()}
            assert "origin" not in hdrs and "host" not in hdrs
            assert "x-forwarded-host" not in hdrs
            assert not kw.get("cookies")
        # 框架层兜底：模块硬发注入头/显式 Cookie 也被拦
        base = BaseScanner(ctx)
        base.thread_session = lambda: FakeSession()
        before = len(calls)
        assert base.get("http://127.0.0.1:18099/",
                        headers={"Origin": "https://evil.example"}) is None
        assert base.get("http://127.0.0.1:18099/",
                        headers={"Host": "injected-host.example"}) is None
        assert base.get("http://127.0.0.1:18099/",
                        cookies={"rememberMe": "test"}) is None
        assert base.probe_get("http://127.0.0.1:18099/.env") is None
        assert len(calls) == before
    finally:
        ctx.close()


def test_lab_dirbust_403_not_dead_branch():
    """403/500 路径判定不能被 Response 真值吞掉（dirbust 死分支）。"""
    from modules.dirbust import DirBuster

    cfg = ScanConfig(target="http://example.com", retries=0,
                     min_severity="low")
    ctx, scanner, _ = _module_with_fake(
        DirBuster, cfg, lambda m, u, kw: _FakeResp(403, "forbidden"))
    try:
        assert scanner._check("/admin") == "http://example.com/admin"
        assert any("存在但受限" in f.detail for f in ctx.result.findings)
    finally:
        ctx.close()


if __name__ == "__main__":
    # 允许不装 pytest 也能跑（运行器必须在文件末尾，否则其后的
    # test_* 在脚本模式下根本不会被定义/执行）
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in fns:
        try:
            fn(); passed += 1
            print(f"  PASS  {fn.__name__}")
        except Exception as e:
            print(f"  FAIL  {fn.__name__}: {type(e).__name__}: {e}")
    print(f"\n{passed}/{len(fns)} 通过")
    sys.exit(0 if passed == len(fns) else 1)
