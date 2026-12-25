"""
E 组功能测试：20 插件市场 / 21 Web UI 任务队列 / 22 YAML 规则 /
扩攻击面新检测模块（oauth_misconfig、rate_limit、mass_assignment、
backup_files、debug_endpoints）。全部本地 mock / 临时目录，无外网。

运行: python -m pytest tests/test_feat_e.py -v
"""
import hashlib
import json
import os
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FakeResp:
    def __init__(self, status=200, text="", headers=None, content=None,
                 url="http://127.0.0.1/"):
        self.status_code = status
        self.text = text
        self.headers = headers or {}
        self.content = content if content is not None else text.encode()
        self.url = url


def make_scanner(cls, passive=False, exploit=True):
    from core.config import ScanConfig
    from core.result import ScanResult
    from core.scanner import ScanContext
    cfg = ScanConfig(target="http://127.0.0.1:18099", passive=passive,
                     exploit=exploit, retries=0)
    result = ScanResult(cfg.target, min_severity="INFO")
    ctx = ScanContext(cfg, result)
    return cls(ctx), result, ctx


PLUGIN_V1 = b'''from core.scanner import BaseScanner


class DemoScanner(BaseScanner):
    name = "demo_plugin"
    passive = True

    def run(self):
        pass
'''
PLUGIN_V2 = PLUGIN_V1.replace(b"pass", b"return  # v2")


def _entry(data, version="1.0.0", name="demo_plugin", **kw):
    e = {"name": name, "version": version, "description": "demo",
         "author": "test", "file": "demo_plugin.py",
         "sha256": hashlib.sha256(data).hexdigest()}
    e.update(kw)
    return e


# ================================================================ 20 插件市场
def test_market_local_index_install_update_uninstall(tmp_path):
    from core import plugin_market as pm
    src = tmp_path / "src"
    src.mkdir()
    (src / "demo_plugin.py").write_bytes(PLUGIN_V1)
    index = src / "index.json"
    index.write_text(json.dumps({"plugins": [_entry(PLUGIN_V1)]}))
    dest = str(tmp_path / "plugins")

    entries = pm.load_index(str(index))
    assert [e["name"] for e in entries] == ["demo_plugin"]
    assert pm.check_updates(entries, dest)[0]["installed"] is None

    rec = pm.install_by_name("demo_plugin", entries, dest)
    assert rec["version"] == "1.0.0"
    assert (tmp_path / "plugins" / "demo_plugin.py").read_bytes() == PLUGIN_V1
    assert pm.list_installed(dest)["demo_plugin"]["version"] == "1.0.0"
    assert pm.verify_installed(dest) == []
    # 同版重装拒绝
    with pytest.raises(pm.MarketError):
        pm.install_by_name("demo_plugin", entries, dest)

    # 发布 v2 -> check_updates 看见 -> update_all 升级且留 .bak
    (src / "demo_plugin.py").write_bytes(PLUGIN_V2)
    index.write_text(json.dumps(
        {"plugins": [_entry(PLUGIN_V2, version="2.0.0")]}))
    entries = pm.load_index(str(index))
    row = pm.check_updates(entries, dest)[0]
    assert row["update_available"] is True and row["installed"] == "1.0.0"
    assert pm.update_all(entries, dest) == [
        {"name": "demo_plugin", "ok": True, "from": "1.0.0", "to": "2.0.0"}]
    assert (tmp_path / "plugins" / "demo_plugin.py").read_bytes() == PLUGIN_V2
    assert (tmp_path / "plugins" / "demo_plugin.py.bak").exists()

    # 篡改已装文件 -> verify 报警；卸载只删市场装的
    (tmp_path / "plugins" / "demo_plugin.py").write_bytes(b"tampered")
    assert pm.verify_installed(dest)[0]["name"] == "demo_plugin"
    (tmp_path / "plugins" / "mine.py").write_bytes(PLUGIN_V1)
    assert pm.uninstall("mine", dest) is False
    assert (tmp_path / "plugins" / "mine.py").exists()
    assert pm.uninstall("demo_plugin", dest) is True
    assert not (tmp_path / "plugins" / "demo_plugin.py").exists()
    assert pm.list_installed(dest) == {}


def test_market_url_install_with_mock_fetcher(tmp_path):
    from core import plugin_market as pm
    entry = _entry(PLUGIN_V1, file=None,
                   url="https://plugins.example.com/demo_plugin.py")
    entry.pop("file")
    seen = []
    rec = pm.install(entry, str(tmp_path),
                     fetcher=lambda u: seen.append(u) or PLUGIN_V1)
    assert seen == ["https://plugins.example.com/demo_plugin.py"]
    assert rec["source"].startswith("https://")


def test_market_rejects_bad_entries_and_sources(tmp_path):
    from core import plugin_market as pm
    dest = str(tmp_path)
    # sha256 不符
    with pytest.raises(pm.MarketError, match="sha256"):
        pm.install(_entry(PLUGIN_V2), dest, fetcher=lambda u: PLUGIN_V1)
    assert not (tmp_path / "demo_plugin.py").exists()
    # 无 sha256
    bad = _entry(PLUGIN_V1)
    del bad["sha256"]
    assert pm.validate_entry(bad)
    with pytest.raises(pm.MarketError):
        pm.install(bad, dest, fetcher=lambda u: PLUGIN_V1)
    # 路径穿越式 name
    assert pm.validate_entry(_entry(PLUGIN_V1, name="../evil"))
    assert pm.validate_entry(_entry(PLUGIN_V1, name="a/b"))
    # 非 http(s) url
    assert pm.validate_entry(_entry(PLUGIN_V1, file=None,
                                    url="ftp://x/y.py"))
    # 危险构造 / 非插件源码
    evil = PLUGIN_V1.replace(b"pass", b"__import__('os').system('id')")
    with pytest.raises(pm.MarketError, match="静态校验"):
        pm.install(_entry(evil), dest, fetcher=lambda u: evil)
    with pytest.raises(pm.MarketError, match="静态校验"):
        pm.install(_entry(b"x = 1\n"), dest, fetcher=lambda u: b"x = 1\n")
    # 索引非法条目直接报错
    idx = tmp_path / "bad.json"
    idx.write_text(json.dumps({"plugins": [{"name": "x"}]}))
    with pytest.raises(pm.MarketError):
        pm.load_index(str(idx))


def test_market_example_index_is_valid():
    from core import plugin_market as pm
    entries = pm.load_index(os.path.join(ROOT, "plugins",
                                         "index.example.json"))
    assert entries and entries[0]["name"] == "example_plugin"
    data = open(os.path.join(ROOT, "plugins", "example_plugin.py"),
                "rb").read()
    assert hashlib.sha256(data).hexdigest() == entries[0]["sha256"]
    assert pm.validate_plugin_source(data) == []


def test_market_version_compare():
    from core.plugin_market import version_gt
    assert version_gt("1.2.0", "1.1.9")
    assert version_gt("2.0", "1.9.9")
    assert not version_gt("1.0.0", "1.0.0")
    assert not version_gt("0.9", "1.0")


# ================================================================ 22 YAML 规则
def test_yaml_rule_validation():
    from core import yaml_rules as yr
    ok = {"id": "r1", "name": "x", "severity": "low",
          "request": {"method": "GET", "path": "/a"},
          "matchers": [{"type": "status", "status": [200]}]}
    assert yr.validate_rule(ok) == []
    for bad in [
            {**ok, "request": {"method": "POST", "path": "/a"}},
            {**ok, "request": {"method": "GET", "path": "https://evil/x"}},
            {**ok, "request": {"method": "GET", "path": "//evil/x"}},
            {**ok, "request": {"method": "GET", "path": "/../etc"}},
            {**ok, "request": {"method": "GET", "path": r"/..\etc"}},
            {**ok, "request": {"method": "GET", "path": r"..\etc"}},
            {**ok, "request": {"method": "GET", "path": "/",
                               "headers": {"Cookie": "a=b"}}},
            {**ok, "request": {"method": "GET", "path": "/",
                               "headers": {"Host": "evil"}}},
            {**ok, "severity": "urgent"},
            {**ok, "matchers": []},
            {**ok, "matchers": [{"type": "regex", "regex": "([bad"}]},
            {**ok, "id": "../x"},
    ]:
        assert yr.validate_rule(bad), bad


def test_yaml_rule_evaluate_matchers():
    from core import yaml_rules as yr
    rules, errors = yr.parse_rules({"rules": [{
        "id": "r1", "name": "后台", "severity": "medium",
        "request": {"path": "/admin"},
        "matchers": [
            {"type": "status", "status": [200]},
            {"type": "word", "words": ["后台管理"]},
            {"type": "absent", "words": ["login"]},
            {"type": "header", "name": "X-Powered-By", "contains": "PHP"},
            {"type": "regex", "part": "header", "regex": r"Server:\s*nginx"},
        ]}]})
    assert errors == [] and len(rules) == 1
    hit = FakeResp(200, "欢迎 后台管理", {"X-Powered-By": "PHP/8",
                                         "Server": "nginx"})
    miss = FakeResp(200, "please login", {"Server": "apache"})
    assert yr.evaluate(rules[0], hit) is True
    assert yr.evaluate(rules[0], miss) is False
    assert yr.evaluate(rules[0], None) is False


def test_yaml_examples_load():
    from core import yaml_rules as yr
    rules, errors = yr.load_rules([yr.default_rules_dir()])
    assert errors == []
    ids = {r["id"] for r in rules}
    assert "example-server-version-header" in ids
    assert any(not r["enabled"] for r in rules)      # 猜路径示例默认禁用


def test_yaml_run_rules_passive_boundary():
    from core import yaml_rules as yr
    from modules.custom_rules import YamlRulesScanner
    rules, _ = yr.parse_rules({"rules": [
        {"id": "home", "name": "首页标记", "severity": "low",
         "request": {"path": "/"},
         "matchers": [{"type": "word", "words": ["DEBUG"]}]},
        {"id": "guess", "name": "猜路径", "severity": "high",
         "request": {"path": "/secret-admin"},
         "matchers": [{"type": "status", "status": [200]},
                      {"type": "word", "words": ["panel"]}]},
    ]})
    # 被动：只看基线，猜路径规则不发请求
    scanner, result, ctx = make_scanner(YamlRulesScanner, passive=True)
    probed = []
    scanner.baseline = lambda url=None: FakeResp(200, "DEBUG on")
    scanner.probe_get = lambda url, **kw: probed.append(url)
    assert yr.run_rules(scanner, rules) == 1
    assert probed == []
    assert len(result.findings) == 1
    ctx.close()
    # 非被动：猜路径规则经 probe_get 执行
    scanner, result, ctx = make_scanner(YamlRulesScanner, passive=False)
    scanner.baseline = lambda url=None: FakeResp(200, "clean")
    scanner.probe_get = lambda url, **kw: FakeResp(200, "admin panel")
    assert yr.run_rules(scanner, rules) == 1
    assert result.findings[0].severity == "HIGH"
    ctx.close()


def test_yaml_scanner_custom_dir(tmp_path):
    from modules.custom_rules import YamlRulesScanner
    (tmp_path / "mine.yaml").write_text(
        "rules:\n  - id: mine\n    name: 我的规则\n    severity: medium\n"
        "    request: {path: /}\n"
        "    matchers: [{type: word, words: [HELLO]}]\n",
        encoding="utf-8")
    scanner, result, ctx = make_scanner(YamlRulesScanner)
    scanner.config.yaml_rules_dir = str(tmp_path)
    scanner.baseline = lambda url=None: FakeResp(200, "say HELLO")
    scanner.run()
    assert len(result.findings) == 1
    assert "我的规则" in result.findings[0].detail
    ctx.close()


# ================================================================ 21 任务队列
def test_taskqueue_fifo_concurrency_progress_cancel():
    from webui.taskqueue import QueueFull, ScanQueue
    gate = threading.Event()
    started = []

    def runner(job, report):
        started.append(job.id)
        report({"type": "progress", "done": 1, "total": 4,
                "module": "headers", "findings": 2})
        gate.wait(5)

    q = ScanQueue(runner, max_concurrent=1, max_queue=2)
    j1 = q.submit({"target": "http://a"}, job_id="aaaaaaaaaaaa")
    deadline = time.time() + 5
    while q.get(j1.id)["status"] != "running" and time.time() < deadline:
        time.sleep(0.01)
    j2 = q.submit({"target": "http://b"}, job_id="bbbbbbbbbbbb")
    j3 = q.submit({"target": "http://c"}, job_id="cccccccccccc")
    assert q.get(j2.id)["position"] == 1
    assert q.get(j3.id)["position"] == 2
    snap = q.get(j1.id)
    assert snap["progress"]["module"] == "headers" and snap["percent"] == 25
    with pytest.raises(QueueFull):
        q.submit({"target": "http://d"})
    # 取消排队任务；运行中不可取消
    assert q.cancel(j3.id) is True
    assert q.cancel(j1.id) is False
    assert q.get(j3.id)["status"] == "cancelled"
    gate.set()
    deadline = time.time() + 5
    while time.time() < deadline and q.get(j2.id)["status"] != "done":
        time.sleep(0.01)
    assert q.get(j1.id)["status"] == "done"
    assert q.get(j2.id)["status"] == "done"
    assert started == [j1.id, j2.id]        # FIFO 且被取消的没跑
    counts = q.counts()
    assert counts["done"] == 2 and counts["cancelled"] == 1


def test_taskqueue_runner_error_marks_job():
    from webui.taskqueue import ScanQueue

    def boom(job, report):
        raise RuntimeError("scan exploded")

    q = ScanQueue(boom, max_concurrent=1, max_queue=5)
    job = q.submit({"target": "http://a"})
    deadline = time.time() + 5
    while time.time() < deadline and (
            q.get(job.id)["status"] == "queued"
            or q.get(job.id)["status"] == "running"):
        if time.time() > deadline:
            break
        time.sleep(0.01)
    snap = q.get(job.id)
    assert snap["status"] == "error" and "exploded" in snap["error"]


def test_webui_queue_wiring():
    src = open(os.path.join(ROOT, "webui", "app.py"),
               encoding="utf-8").read()
    for needle in ('SCAN_QUEUE.submit', '@app.route("/queue")',
                   '@app.route("/status/<sid>")',
                   '@app.route("/cancel/<sid>"', "QueueFull", "pollQueue"):
        assert needle in src, needle


def test_webui_queue_endpoints_flask():
    pytest.importorskip("flask")
    import webui.app as webapp
    client = webapp.app.test_client()
    r = client.get("/queue")
    assert r.status_code == 200
    assert "counts" in r.get_json() and "jobs" in r.get_json()
    assert client.get("/status/nothex").status_code == 404
    assert client.post("/cancel/000000000000").status_code == 404


# ================================================================ 新检测模块
def test_new_modules_registered():
    from core import registry
    names = {c.name for c in registry.all_scanners()}
    for name in ("oauthmisconfig", "ratelimit", "massassign",
                 "backupfiles", "debugendpoints", "yamlrules"):
        assert name in names, name
        assert name in registry.ORDER and name in registry.DISPLAY
    missing_order, missing_display = registry.missing_meta()
    for name in ("oauthmisconfig", "ratelimit", "massassign",
                 "backupfiles", "debugendpoints", "yamlrules"):
        assert name not in missing_order and name not in missing_display


def test_oauth_misconfig_analysis():
    from modules.oauth_misconfig import (analyze_authorize_url,
                                         analyze_discovery)
    bad = ("https://idp.example/authorize?client_id=x&response_type=token"
           "&redirect_uri=http://app.example/cb&scope=openid+offline_access")
    details = " ".join(d for _, d in analyze_authorize_url(bad))
    assert "隐式流" in details and "state" in details
    assert "http" in details and "offline_access" in details
    good = ("https://idp.example/authorize?client_id=x&response_type=code"
            "&redirect_uri=https://app.example/cb&state=abc"
            "&code_challenge=xyz&code_challenge_method=S256&scope=openid")
    assert analyze_authorize_url(good) == []
    doc = {"issuer": "http://idp.example",
           "authorization_endpoint": "http://idp.example/auth",
           "grant_types_supported": ["implicit", "password",
                                     "authorization_code"],
           "code_challenge_methods_supported": ["plain"]}
    details = " ".join(d for _, d in analyze_discovery(doc))
    assert "implicit" in details and "password" in details
    assert "plain" in details and "http" in details


def test_oauth_misconfig_passive_no_requests():
    from modules.oauth_misconfig import OAuthMisconfigScanner
    scanner, result, ctx = make_scanner(OAuthMisconfigScanner, passive=True)
    ctx.discovered_urls.append(
        "http://127.0.0.1:18099/authorize?client_id=x&response_type=token")
    scanner.probe_get = lambda *a, **kw: pytest.fail("被动模式不应发请求")
    scanner.run()
    assert result.findings
    ctx.close()


def test_rate_limit_detection_and_passive():
    from modules.rate_limit import (RateLimitScanner, has_limit_headers,
                                    pick_endpoint)
    assert has_limit_headers({"X-RateLimit-Limit": "100"})
    assert not has_limit_headers({"Server": "nginx"})
    assert pick_endpoint(["http://127.0.0.1:18099/login"],
                         "http://127.0.0.1:18099") .endswith("/login")
    # 无限流：12 次全通 -> LOW 疑似
    scanner, result, ctx = make_scanner(RateLimitScanner)
    scanner.baseline = lambda url=None: FakeResp(200, "ok")
    calls = []
    scanner.get = lambda url, **kw: calls.append(url) or FakeResp(200, "ok")
    scanner.run()
    assert len(calls) == RateLimitScanner.BURST
    assert len(result.findings) == 1
    assert result.findings[0].severity == "LOW"
    ctx.close()
    # 有 429：不报
    scanner, result, ctx = make_scanner(RateLimitScanner)
    scanner.baseline = lambda url=None: FakeResp(200, "ok")
    seq = iter([FakeResp(200), FakeResp(200), FakeResp(429)])
    scanner.get = lambda url, **kw: next(seq)
    scanner.run()
    assert result.findings == []
    ctx.close()
    # 被动：不发请求
    scanner, result, ctx = make_scanner(RateLimitScanner, passive=True)
    scanner.get = lambda *a, **kw: pytest.fail("被动模式不应发请求")
    scanner.run()
    assert result.findings == []
    ctx.close()


def test_mass_assignment_passive_and_echo():
    from modules.mass_assignment import (MassAssignmentScanner, echo_verdict,
                                         privileged_params)
    assert privileged_params({"name": "a", "is_admin": "0"}) == ["is_admin"]
    assert echo_verdict("wvs_mass_x", '{"wvs_mass_probe":"wvs_mass_x"}')
    # 被动表单分析 + 主动回显
    scanner, result, ctx = make_scanner(MassAssignmentScanner)
    ctx.injection_points.append(
        {"url": "http://127.0.0.1:18099/api/profile", "method": "POST",
         "params": {"name": "a", "role": "user"}, "source": "form"})
    ctx.injection_points.append(
        {"url": "http://127.0.0.1:18099/login", "method": "POST",
         "params": {"user": "a"}, "source": "form"})
    sent = []

    def fake_request(method, url, data=None, **kw):
        sent.append((url, dict(data or {})))
        return FakeResp(200, json.dumps(data or {}))
    scanner.request = fake_request
    scanner.run()
    details = " ".join(f.detail for f in result.findings)
    assert "特权字段" in details and "批量赋值" in details
    assert [u for u, _ in sent] == ["http://127.0.0.1:18099/api/profile"]
    assert sent[0][1]["is_admin"] == "false"     # 无害值，不提权
    ctx.close()
    # no-exploit：只被动分析，不发主动请求
    scanner, result, ctx = make_scanner(MassAssignmentScanner, exploit=False)
    ctx.injection_points.append(
        {"url": "http://127.0.0.1:18099/api/profile", "method": "POST",
         "params": {"name": "a"}, "source": "form"})
    scanner.request = lambda *a, **kw: pytest.fail("no-exploit 不应主动探测")
    scanner.run()
    ctx.close()


def test_backup_files_signatures_and_run():
    from modules.backup_files import BackupFilesScanner, signature_ok
    assert signature_ok("zip", b"PK\x03\x04rest", "")
    assert not signature_ok("zip", b"<html>404", "<html>404")
    assert signature_ok("sql", b"", "-- mysqldump\nINSERT INTO t VALUES(1);")
    assert signature_ok("env", b"", "DB_PASSWORD=secret\nAPP_KEY=x")
    assert not signature_ok("anytext", b"", "<html>welcome</html>" * 5)
    scanner, result, ctx = make_scanner(BackupFilesScanner)
    scanner.calibrate_soft404 = lambda: None
    scanner.is_soft404 = lambda r: False

    def fake_probe(url, **kw):
        assert kw.get("anonymous") is True
        if url.endswith("/backup.zip"):
            return FakeResp(200, "", content=b"PK\x03\x04" + b"x" * 100,
                            url=url)
        if url.endswith("/db.sql"):
            return FakeResp(200, "CREATE TABLE users (id int);", url=url)
        return FakeResp(404, "nope", url=url)
    scanner.probe_get = fake_probe
    scanner.run()
    sevs = sorted(f.severity for f in result.findings)
    assert sevs == ["CRITICAL", "HIGH"]
    ctx.close()


def test_debug_endpoints_signatures_and_run():
    from modules.debug_endpoints import DebugEndpointsScanner, signature_ok
    assert signature_ok(["phpinfo()"], "xx PHPINFO() yy")
    assert not signature_ok(["phpinfo()"], "hello")
    scanner, result, ctx = make_scanner(DebugEndpointsScanner)
    scanner.calibrate_soft404 = lambda: None
    scanner.is_soft404 = lambda r: False

    def fake_probe(url, **kw):
        assert kw.get("anonymous") is True
        if url.endswith("/phpinfo.php"):
            return FakeResp(200, "<title>phpinfo()</title>", url=url)
        if url.endswith("/actuator/env"):
            return FakeResp(200, '{"propertySources":[]}', url=url)
        return FakeResp(404, "nope", url=url)
    scanner.probe_get = fake_probe
    scanner.run()
    assert len(result.findings) == 2
    assert all(f.severity == "HIGH" for f in result.findings)
    ctx.close()
