"""
优化项 A 组测试：2 模板指纹预筛选 / 3 headless 执行器 /
9 GraphQL-JWT 检测增强。全部本地 mock，无外网、不装 playwright。

运行: python -m pytest tests/test_opt_a.py -v
"""
import json
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class FakeResp:
    def __init__(self, status=200, text="", headers=None):
        self.status_code = status
        self.text = text
        self.headers = headers or {}
        self.content = text.encode()


def make_scanner(cls, passive=False, exploit=True, **cfg_kw):
    from core.config import ScanConfig
    from core.result import ScanResult
    from core.scanner import ScanContext
    cfg = ScanConfig(target="http://127.0.0.1:18099", passive=passive,
                     exploit=exploit, retries=0, **cfg_kw)
    result = ScanResult(cfg.target, min_severity="INFO")
    ctx = ScanContext(cfg, result)
    return cls(ctx), result, ctx


def tpl(tid, name, tags, product=None, source="builtin/x.yaml"):
    info = {"name": name, "severity": "high", "tags": tags}
    if product:
        info["metadata"] = {"product": product}
    return {"id": tid, "info": info, "_source": source,
            "http": [{"method": "GET", "path": ["/"]}]}


WP = tpl("wp-rce", "WordPress Plugin RCE", "cve,wordpress,rce")
JOOMLA = tpl("joomla-rce", "Joomla RCE", "cve,joomla,rce")
GENERIC = tpl("generic-rce", "Generic RCE Check", "cve,rce,exposure")
WEBLOGIC = tpl("wl-rce", "Oracle WebLogic RCE", "cve,rce",
               product="weblogic_server")


# ================================================================ 2 预筛选
def test_prefilter_no_fingerprint_keeps_all():
    from core.poc_prefilter import prefilter_templates
    r = prefilter_templates([WP, JOOMLA, GENERIC], [])
    assert [t["id"] for t in r.kept] == ["wp-rce", "joomla-rce", "generic-rce"]
    assert r.skipped == [] and r.stats["kept"] == 3
    r = prefilter_templates([WP, JOOMLA], None, mode="strict")
    assert len(r.kept) == 2


def test_prefilter_strict_match_generic_keep_other_skip():
    from core.poc_prefilter import prefilter_templates
    fps = [{"name": "WordPress", "category": "CMS", "version": "6.0"},
           {"name": "Nginx", "category": "服务器", "version": ""}]
    r = prefilter_templates([JOOMLA, GENERIC, WP, WEBLOGIC], fps)
    # 命中排最前、通用保留、明确其它产品跳过
    assert [t["id"] for t in r.kept] == ["wp-rce", "generic-rce"]
    assert [t["id"] for t in r.skipped] == ["joomla-rce", "wl-rce"]
    by_id = {d.template["id"]: d for d in r.decisions}
    assert by_id["wp-rce"].priority == 0
    assert by_id["wp-rce"].matched_on == ("wordpress",)
    assert by_id["generic-rce"].priority == 1
    assert by_id["joomla-rce"].action == "skip"


def test_prefilter_prioritize_keeps_all_sorted():
    from core.poc_prefilter import select_templates
    kept = select_templates([JOOMLA, GENERIC, WP], ["wordpress"],
                            mode="prioritize")
    assert [t["id"] for t in kept] == ["wp-rce", "generic-rce", "joomla-rce"]


def test_prefilter_weak_fingerprint_does_not_skip():
    from core.poc_prefilter import prefilter_templates
    # 只有 Nginx+PHP：WordPress 完全可能藏在后面，不误杀
    fps = [{"name": "Nginx", "category": "服务器"},
           {"name": "PHP", "category": "语言"}]
    r = prefilter_templates([WP, JOOMLA], fps, mode="strict")
    assert len(r.kept) == 2 and r.skipped == []


def test_prefilter_alias_and_name_match():
    from core.poc_prefilter import classify_template
    spring = tpl("sb", "Spring Boot Actuator Exposure", "spring,actuator")
    d = classify_template(spring, [("Spring Boot", "框架", "3.0")])
    assert d.action == "keep" and d.priority == 0
    # Apache（弱指纹）不靠 name 子串命中 Apache Tomcat 模板
    tomcat = tpl("tc", "Apache Tomcat RCE", "cve,tomcat,rce")
    d = classify_template(tomcat, [{"name": "Apache", "category": "服务器"}])
    assert d.priority == 2 and d.action == "keep"  # 弱指纹不跳过
    # 强指纹 Tomcat 命中
    d = classify_template(tomcat, [{"name": "Tomcat", "category": "服务器"}])
    assert d.priority == 0


def test_prefilter_input_forms_and_bad_mode():
    from core.poc_prefilter import fingerprint_entries, prefilter_templates
    assert fingerprint_entries("WordPress") == [("wordpress", None)]
    assert fingerprint_entries({"WordPress": "CMS"}) == [("wordpress", "CMS")]
    assert fingerprint_entries([("Joomla", "CMS", "4")]) == [("joomla", "CMS")]
    with pytest.raises(ValueError):
        prefilter_templates([WP], ["wordpress"], mode="bogus")
    r = prefilter_templates([JOOMLA, WP], ["wordpress"], mode="off")
    assert [t["id"] for t in r.kept] == ["joomla-rce", "wp-rce"]


def test_poc_select_prefilter_opt_in_default_unchanged():
    from core.config import ScanConfig
    from modules.poc import PoCScanner
    assert ScanConfig(target="http://x").poc_prefilter is False

    scanner, _result, ctx = make_scanner(PoCScanner)
    ctx.add_fingerprint("WordPress", "CMS", "6.0")
    templates = [WP, JOOMLA, GENERIC]
    # 默认关：行为不变，builtin 全保留
    assert len(scanner._select(templates)) == 3
    # 开启 strict：跳过 Joomla，WordPress 排前
    scanner.config.poc_prefilter = True
    kept = scanner._select(templates)
    assert [t["id"] for t in kept] == ["wp-rce", "generic-rce"]
    # 显式 poc_ids 点名：只排序不跳过
    scanner.config.poc_ids = ["joomla-rce"]
    kept = scanner._select(templates)
    assert [t["id"] for t in kept] == ["joomla-rce"]


# ================================================================ 3 headless
class FakePage:
    def __init__(self, html="", evaluate_result=True):
        self.html = html
        self.evaluate_result = evaluate_result
        self.visited = []
        self.evaluated = []
        self.route_handler = None
        self.timeout_ms = None

    def set_default_timeout(self, ms):
        self.timeout_ms = ms

    def route(self, pattern, handler):
        self.route_handler = (pattern, handler)

    def goto(self, url, timeout=None):
        self.visited.append(url)
        return FakeResp(200)

    def wait_for_load_state(self, state, timeout=None):
        pass

    def evaluate(self, code):
        self.evaluated.append(code)
        return self.evaluate_result

    def content(self):
        return self.html


class FakeBrowser:
    def __init__(self, page):
        self.page = page
        self.closed = False

    def new_page(self):
        return self.page

    def close(self):
        self.closed = True


def test_headless_unsupported_inventory():
    from core.headless import load_unsupported_templates, unsupported_summary
    summary = unsupported_summary()
    assert sorted(summary["headless"]) == ["CVE-2022-0776", "CVE-2022-26263"]
    assert sorted(summary["javascript"]) == [
        "CVE-2021-2135", "CVE-2026-34486", "CVE-2026-50751"]
    assert len(load_unsupported_templates()) == 5


def test_headless_no_playwright_graceful_skip(monkeypatch):
    import core.headless as hl
    monkeypatch.setattr(hl, "playwright_available", lambda: False)
    runner = hl.HeadlessRunner("http://127.0.0.1:18099")
    results = runner.run_unsupported()
    assert len(results) == 5
    assert all(r.status == "skipped" and not r.matched for r in results)
    headless = [r for r in results if r.protocol == "headless"]
    assert all("pip install playwright" in r.reason for r in headless)
    # 3 个 javascript 是 nuclei 网络利用脚本：明确拒绝而非假装执行
    js = [r for r in results if r.protocol == "javascript"]
    assert all("nuclei" in r.reason for r in js)


def test_headless_mock_run_five_templates():
    from core.headless import HeadlessRunner
    page = FakePage(
        html='<frame src="javascript:console.log(document.domain)"> webhelp4.js',
        evaluate_result=True)
    browser = FakeBrowser(page)
    runner = HeadlessRunner("http://127.0.0.1:18099",
                            browser_factory=lambda: browser)
    results = {r.template_id: r for r in runner.run_unsupported()}
    # RevealJS：script 返回 True -> "true" 命中 word matcher
    assert results["CVE-2022-0776"].status == "matched"
    assert results["CVE-2022-0776"].outputs["extract"] == "true"
    # 用友 U8：body 两词 and 命中
    assert results["CVE-2022-26263"].status == "matched"
    # 3 个网络利用 JS 模板跳过，浏览器根本没为它们导航
    for tid in ("CVE-2021-2135", "CVE-2026-34486", "CVE-2026-50751"):
        assert results[tid].status == "skipped"
    assert all(u.startswith("http://127.0.0.1:18099") for u in page.visited)
    assert page.route_handler is not None       # 跨源请求守卫已注册
    assert browser.closed


def test_headless_simple_javascript_and_safety():
    from core.headless import HeadlessRunner, is_simple_javascript
    assert is_simple_javascript("document.title")
    assert not is_simple_javascript("fetch('http://evil.example/')")
    assert not is_simple_javascript("const net = require('nuclei/net');")

    simple = {"id": "simple-js", "info": {"name": "t"},
              "javascript": [{"code": "document.title",
                              "matchers": [{"type": "word",
                                            "words": ["hello"]}]}]}
    page = FakePage(html="<title>hello</title>", evaluate_result="hello")
    runner = HeadlessRunner("http://127.0.0.1:18099",
                            browser_factory=lambda: FakeBrowser(page))
    r = runner.run_template(simple)
    assert r.status == "matched" and r.outputs["result"] == "hello"
    assert page.visited == ["http://127.0.0.1:18099"]

    # 跨源导航拒绝
    evil = {"id": "evil", "info": {"name": "t"},
            "headless": [{"steps": [{"action": "navigate",
                                     "args": {"url": "http://evil.example/"}}],
                          "matchers": [{"type": "word", "words": ["x"]}]}]}
    r = runner.run_template(evil)
    assert r.status == "error" and "跨源" in r.reason


def test_headless_matchers_pure():
    from core.headless import evaluate_matchers
    assert evaluate_matchers(
        [{"type": "word", "part": "extract", "words": ["true"]}],
        {"extract": "true"})
    assert not evaluate_matchers(
        [{"type": "word", "words": ["a", "b"], "condition": "and"}],
        {"body": "only a"})
    assert evaluate_matchers(
        [{"type": "regex", "regex": [r"v\d+\.\d+"]}], {"body": "v1.2"})
    assert evaluate_matchers(
        [{"type": "word", "words": ["nope"], "negative": True}],
        {"body": "clean"})
    assert not evaluate_matchers([], {"body": "x"})
    assert not evaluate_matchers(
        [{"type": "unknown-type", "words": ["x"]}], {"body": "x"})


# ================================================================ 9 GraphQL
def test_graphql_pure_detectors():
    from modules.graphql_jwt import (detect_batching,
                                     detect_field_suggestions,
                                     detect_introspection,
                                     is_graphql_response)
    ok = json.dumps({"data": {"__schema": {
        "queryType": {"name": "Query"},
        "types": [{"name": "Query", "kind": "OBJECT"}]}}})
    assert detect_introspection(ok)
    # 错误响应里仅出现 __schema 字样不算内省开启
    err = json.dumps({"errors": [{"message":
                      'Cannot query field "__schemaa". Did you mean "__schema"?'}]})
    assert not detect_introspection(err)
    assert detect_field_suggestions(err) == ["__schema"]

    batch = json.dumps([{"data": {"__typename": "Query"}},
                        {"data": {"__typename": "Query"}}])
    assert detect_batching(batch)
    assert not detect_batching(json.dumps({"data": {"__typename": "Query"}}))
    assert not detect_batching(json.dumps([{"errors": [{"message": "x"}]}] * 2))
    assert is_graphql_response(batch) and not is_graphql_response("<html>")


def test_graphql_scanner_mock_and_passive_guard():
    from modules.graphql_jwt import GraphQLJWTScanner
    assert GraphQLJWTScanner.passive is False

    scanner, result, _ctx = make_scanner(GraphQLJWTScanner)
    scanner.baseline = lambda url=None: FakeResp(200, "<html></html>")

    def fake_post(url, data=None, json=None, **kw):
        if not url.endswith("/graphql"):
            return FakeResp(404, "not found")
        if isinstance(json, list):
            return FakeResp(200, '[{"data":{"__typename":"Query"}},'
                                 '{"data":{"__typename":"Query"}}]')
        q = (json or {}).get("query", "")
        if "__schema{" in q:
            return FakeResp(200, '{"data":{"__schema":{"queryType":'
                                 '{"name":"Query"},"types":[{"name":"Query"}]}}}')
        if "__schemaa" in q:
            return FakeResp(200, '{"errors":[{"message":"Cannot query field '
                                 '\\"__schemaa\\". Did you mean \\"__schema\\"?"}]}')
        return FakeResp(200, '{"data":{"__typename":"Query"}}')

    scanner.post = fake_post
    scanner.run()
    details = " | ".join(f.detail for f in result.findings)
    assert "introspection" in details
    assert "批处理" in details
    assert "字段建议" in details

    # passive 模式：整模块不发请求
    scanner2, result2, _ = make_scanner(GraphQLJWTScanner, passive=True)
    scanner2.post = lambda *a, **kw: (_ for _ in ()).throw(
        AssertionError("passive 不应发 POST"))
    scanner2.run()
    assert result2.findings == []


# ================================================================ 9 JWT
def _token(header, payload, secret=None):
    from modules.jwt_check import _b64e, sign_hs
    if secret is not None:
        return sign_hs(header, payload, secret)
    head = _b64e(json.dumps(header).encode())
    body = _b64e(json.dumps(payload).encode())
    return f"{head}.{body}."


def _codes(findings):
    return {f["code"] for f in findings}


def test_jwt_alg_none_and_empty_signature():
    from modules.graphql_jwt import analyze_jwt
    now = 1_700_000_000
    for alg in ("none", "None", "NONE"):
        tok = _token({"alg": alg, "typ": "JWT"}, {"sub": "1", "exp": now + 60})
        assert "alg_none" in _codes(analyze_jwt(tok, now=now))
    tok = _token({"alg": "HS256"}, {"sub": "1", "exp": now + 60})
    assert "empty_signature" in _codes(analyze_jwt(tok, now=now))
    tok = _token({"typ": "JWT"}, {"sub": "1", "exp": now + 60})
    assert "alg_missing" in _codes(analyze_jwt(tok, now=now))


def test_jwt_weak_secret_offline_only():
    from modules.graphql_jwt import analyze_jwt
    now = 1_700_000_000
    weak = _token({"alg": "HS256"}, {"sub": "1", "exp": now + 60},
                  secret="secret")
    findings = analyze_jwt(weak, now=now)
    hit = [f for f in findings if f["code"] == "weak_secret"]
    assert hit and hit[0]["secret"] == "secret"
    strong = _token({"alg": "HS256"}, {"sub": "1", "exp": now + 60},
                    secret="x9f2-long-random-key-not-in-dict-7c41")
    assert "weak_secret" not in _codes(analyze_jwt(strong, now=now))
    # 自定义字典注入
    assert "weak_secret" in _codes(
        analyze_jwt(strong, now=now,
                    secrets=["x9f2-long-random-key-not-in-dict-7c41"]))


def test_jwt_kid_features_and_time_claims():
    from modules.graphql_jwt import analyze_jwt, kid_injection_features
    assert kid_injection_features({"kid": "key-2024-01"}) == []
    assert "path_traversal" in kid_injection_features(
        {"kid": "../../etc/passwd"})
    assert "sql_meta" in kid_injection_features({"kid": "1' OR 1=1 --"})
    assert "null_byte" in kid_injection_features({"kid": "a\x00b"})
    assert "remote_url" in kid_injection_features(
        {"kid": "https://evil.example/key"})
    assert kid_injection_features({}) == []

    now = 1_700_000_000
    base = {"alg": "RS256", "kid": "../secret"}
    assert "kid_injection" in _codes(
        analyze_jwt(_token(base, {"exp": now + 60}), now=now))
    assert "no_exp" in _codes(
        analyze_jwt(_token({"alg": "RS256"}, {"sub": "1"}), now=now))
    assert "expired" in _codes(
        analyze_jwt(_token({"alg": "RS256"}, {"exp": now - 10}), now=now))
    assert "long_lived" in _codes(analyze_jwt(
        _token({"alg": "RS256"}, {"iat": now, "exp": now + 200 * 86400}),
        now=now))
    assert "nbf_future" in _codes(analyze_jwt(
        _token({"alg": "RS256"}, {"exp": now + 99999, "nbf": now + 9999}),
        now=now))
    # 正常 token（带签名段）只剩 kid_present 信息项
    clean = _token({"alg": "RS256", "kid": "k1"},
                   {"iat": now, "exp": now + 3600}) + "c2ln"
    assert analyze_jwt(clean, now=now) == [
        f for f in analyze_jwt(clean, now=now)
        if f["code"] == "kid_present"]


def test_jwt_static_scanner_passive_no_exploit():
    from modules.graphql_jwt import JWTStaticScanner
    assert JWTStaticScanner.passive is True
    now = int(time.time())
    weak = _token({"alg": "HS256"}, {"sub": "1", "exp": now + 3600},
                  secret="secret")
    # passive + no-exploit 下照常离线检测（不发探测、不伪造）
    scanner, result, _ = make_scanner(
        JWTStaticScanner, passive=True, exploit=False,
        headers={"Authorization": f"Bearer {weak}"})
    scanner.baseline = lambda url=None: FakeResp(200, "<html></html>")
    scanner.run()
    details = " | ".join(f.detail for f in result.findings)
    assert "弱密钥" in details


def test_registry_discovers_new_modules():
    from core import registry
    assert registry.missing_meta() == ([], [])
    assert registry.get("graphqljwt") is not None
    assert registry.get("jwtstatic") is not None
    assert registry.get("graphqljwt").passive is False
    assert registry.get("jwtstatic").passive is True
    names = [c.name for c in registry.all_scanners()]
    assert len(names) == len(set(names))
