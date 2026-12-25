"""D 组功能测试：15 多语言报告 / 16 交付打包 / 17 Burp 联动 /
18 持续监控 / 19 Webhook 通知。

全本地 / mock：不联网、不发真实 webhook（poster 注入假实现）、
不真睡（sleep_fn 注入记录器）。
运行:  python -m pytest tests/test_feat_d.py -v
   或  python tests/test_feat_d.py
"""
import base64
import hashlib
import hmac
import json
import os
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.result import ScanResult
from core.monitor import (Monitor, diff_findings, extract_findings,
                          finding_fingerprint, parse_interval)
from utils import burp, delivery, webhook
from utils.report_i18n import (normalize_lang, render_html, render_markdown,
                               render_text, save_report_i18n, t,
                               translate_category, translate_grade)


def make_result():
    r = ScanResult("http://target.example")
    r.add("SQL 注入", "CRITICAL", "id 参数存在 SQL 注入",
          evidence="You have an error in your SQL syntax",
          url="http://target.example/item?id=1",
          http_request="GET /item?id=1 HTTP/1.1\nHost: target.example\n"
                       "Authorization: Bearer SECRETTOKEN123",
          http_response="HTTP/1.1 500 Internal Server Error\n\nSQL error")
    r.add("安全头缺失", "LOW", "缺少 X-Frame-Options",
          url="http://target.example/")
    r.request_count = 42
    return r


# ---------------------------------------------------------- 15 多语言报告
def test_i18n_default_is_chinese():
    r = make_result()
    md = render_markdown(r)                      # 不传 lang = 中文
    assert "扫描报告" in md and "目标" in md and "风险评分" in md
    assert "SQL 注入" in md and "修复建议" in md
    assert "Scan Report" not in md
    assert normalize_lang(None) == "zh"
    assert normalize_lang("xx-YY") == "zh"       # 未知语言回落中文不抛错


def test_i18n_english_template():
    r = make_result()
    md = render_markdown(r, lang="en")
    assert "Scan Report" in md and "Target" in md and "Risk Score" in md
    assert "SQL Injection" in md                 # 分类名英译
    assert "Missing Security Headers" in md
    assert "parameterized queries" in md         # 英文修复建议
    assert "id 参数存在 SQL 注入" in md           # detail 原文保留不机翻
    assert normalize_lang("en-US") == "en"
    assert normalize_lang("zh-CN") == "zh"
    assert t("title", "en") == "Scan Report"
    assert translate_grade("严重", "en") == "Critical"
    assert translate_category("未知分类", "en") == "未知分类"  # 未收录原样


def test_i18n_html_escapes_and_lang_attr():
    r = ScanResult("http://x.example")
    r.add("XSS", "HIGH", "<script>alert(1)</script>",
          url="http://x.example/?q=<b>")
    html_en = render_html(r, lang="en")
    assert 'lang="en"' in html_en
    assert "<script>alert(1)</script>" not in html_en   # 报告自身防注入
    assert "&lt;script&gt;" in html_en
    html_zh = render_html(r)
    assert 'lang="zh-CN"' in html_zh and "扫描报告" in html_zh


def test_i18n_save_and_dict_input():
    with tempfile.TemporaryDirectory() as tmp:
        p = os.path.join(tmp, "sub", "report_en.md")
        assert save_report_i18n(make_result(), p, lang="en") == p
        with open(p, encoding="utf-8") as fh:
            assert "Scan Report" in fh.read()
        p2 = os.path.join(tmp, "r.html")
        save_report_i18n({"target": "http://d.example", "findings": [
            {"category": "XSS", "severity": "HIGH", "detail": "d",
             "url": "http://d.example/"}]}, p2)          # dict 输入 + 默认中文
        with open(p2, encoding="utf-8") as fh:
            assert "扫描报告" in fh.read()
    assert "发现总数" in render_text(make_result())
    try:
        save_report_i18n(make_result(), "x.pdf")
        raise AssertionError("pdf 应抛 ValueError")
    except ValueError:
        pass


def test_i18n_empty_result():
    r = ScanResult("http://clean.example")
    assert "未发现任何问题" in render_markdown(r)
    assert "No findings" in render_markdown(r, lang="en")


# ---------------------------------------------------------- 16 交付打包
def test_delivery_package_structure_and_verify():
    with tempfile.TemporaryDirectory() as tmp:
        extra = os.path.join(tmp, "notes.txt")
        with open(extra, "w", encoding="utf-8") as fh:
            fh.write("手工备注")
        out = os.path.join(tmp, "pkg.zip")
        info = delivery.build_delivery_package(
            make_result(), out, extra_files=[extra])
        assert info["findings"] == 2 and len(info["sha256"]) == 64
        with zipfile.ZipFile(out) as zf:
            names = zf.namelist()
            manifest = json.loads(zf.read("MANIFEST.json"))
            raw = json.loads(zf.read("raw/findings.json"))
        for expected in ("MANIFEST.json", "README.txt", "report/report.html",
                         "report/report.md", "report/report.json",
                         "report/report.csv", "evidence/001_SQL_注入.txt",
                         "raw/findings.json", "raw/summary.json",
                         "raw/http/001_request.http",
                         "raw/http/001_response.http", "extra/notes.txt"):
            assert expected in names, expected
        assert manifest["target"] == "http://target.example"
        assert manifest["findings"] == 2
        assert all(len(f["sha256"]) == 64 for f in manifest["files"])
        assert raw[0]["category"] == "SQL 注入"
        check = delivery.verify_delivery_package(out)
        assert check["valid"] and not check["missing"] and not check["mismatched"]


def test_delivery_english_and_redact():
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "pkg_en.zip")
        delivery.build_delivery_package(make_result(), out, lang="en",
                                        formats=("html", "md"), redact=True)
        # ZipFile 必须显式关闭，否则 Windows 下临时目录清理时文件被占用
        with zipfile.ZipFile(out) as zf:
            assert "Scan Report" in zf.read("report/report.html").decode()
            evidence = zf.read("evidence/001_SQL_注入.txt").decode()
            assert "SECRETTOKEN123" not in evidence    # 脱敏生效
            assert "***" in evidence
            assert "SECRETTOKEN123" not in zf.read(
                "raw/http/001_request.http").decode()
        assert delivery.verify_delivery_package(out)["valid"]


def test_delivery_rejects_bad_inputs_and_detects_tamper():
    with tempfile.TemporaryDirectory() as tmp:
        try:
            delivery.build_delivery_package(make_result(),
                                            os.path.join(tmp, "a.zip"),
                                            formats=("docx",))
            raise AssertionError("坏格式应抛错")
        except ValueError:
            pass
        try:
            delivery.build_delivery_package(
                make_result(), os.path.join(tmp, "b.zip"),
                extra_files=[os.path.join(tmp, "不存在.txt")])
            raise AssertionError("附加文件不存在应抛错")
        except FileNotFoundError:
            pass
        # 篡改包内文件后 verify 必须发现
        out = os.path.join(tmp, "c.zip")
        delivery.build_delivery_package(make_result(), out, formats=("md",))
        with zipfile.ZipFile(out) as zf:
            entries = {n: zf.read(n) for n in zf.namelist()}
        entries["report/report.md"] = b"tampered"
        with zipfile.ZipFile(out, "w") as zf:
            for n, data in entries.items():
                zf.writestr(n, data)
        check = delivery.verify_delivery_package(out)
        assert not check["valid"] and "report/report.md" in check["mismatched"]
        assert not delivery.verify_delivery_package(
            os.path.join(tmp, "nope.zip"))["valid"]


# ---------------------------------------------------------- 17 Burp 联动
def _b64(text):
    return base64.b64encode(text.encode()).decode()


# 预先算好：f-string 表达式内含反斜杠转义在 Python 3.10 是语法错误（3.12+ 才允许）
_BURP_LOGIN_REQ_B64 = _b64(
    "POST /login?a=1 HTTP/1.1\r\nHost: target.example\r\n\r\nuser=admin")
_BURP_OK_RESP_B64 = _b64("HTTP/1.1 200 OK\r\n\r\nhello")

BURP_ITEMS_XML = f"""<?xml version="1.0"?>
<items burpVersion="2024.1">
  <item>
    <time>Mon Jan 01 00:00:00 CST 2024</time>
    <url><![CDATA[http://target.example/login?a=1]]></url>
    <host ip="1.2.3.4">target.example</host>
    <port>80</port><protocol>http</protocol><method>POST</method>
    <path>/login?a=1</path><extension>null</extension>
    <request base64="true">{_BURP_LOGIN_REQ_B64}</request>
    <status>200</status><responselength>123</responselength>
    <mimetype>HTML</mimetype>
    <response base64="true">{_BURP_OK_RESP_B64}</response>
    <comment></comment>
  </item>
  <item>
    <url>https://target.example/admin</url>
    <host ip="1.2.3.4">target.example</host>
    <port>443</port><protocol>https</protocol><method>GET</method>
    <path>/admin</path>
    <request base64="false">GET /admin HTTP/1.1</request>
    <status>403</status>
    <response base64="false">HTTP/1.1 403 Forbidden</response>
  </item>
</items>"""

BURP_ISSUES_XML = f"""<?xml version="1.0"?>
<issues burpVersion="2024.1">
  <issue>
    <serialNumber>123</serialNumber><type>1048576</type>
    <name>SQL injection</name>
    <host ip="1.2.3.4">http://target.example</host>
    <path>/item</path>
    <location>http://target.example/item?id=1 [id parameter]</location>
    <severity>High</severity><confidence>Certain</confidence>
    <issueBackground>&lt;p&gt;background&lt;/p&gt;</issueBackground>
    <remediationBackground>Use parameterized queries</remediationBackground>
    <issueDetail>The id parameter is injectable</issueDetail>
    <requestresponse>
      <request base64="true">{_b64("GET /item?id=1 HTTP/1.1")}</request>
      <response base64="true">{_b64("HTTP/1.1 500 Error")}</response>
    </requestresponse>
  </issue>
</issues>"""


def test_burp_import_traffic():
    items = burp.import_burp_traffic(BURP_ITEMS_XML)
    assert len(items) == 2
    assert items[0].method == "POST" and items[0].status == 200
    assert "user=admin" in items[0].request          # base64 已解码
    assert "hello" in items[0].response
    assert items[1].request.startswith("GET /admin")  # 非 base64 原样
    assert burp.burp_seed_urls(items) == [
        "http://target.example/login?a=1", "https://target.example/admin"]
    assert burp.burp_seed_urls(items, same_host="other.example") == []
    parsed = burp.parse_burp_xml(BURP_ITEMS_XML)
    assert len(parsed["items"]) == 2 and parsed["issues"] == []


def test_burp_import_issues_into_result():
    issues = burp.import_burp_issues(BURP_ISSUES_XML)
    assert len(issues) == 1
    assert issues[0].severity == "High" and issues[0].confidence == "Certain"
    assert issues[0].url == "http://target.example/item?id=1"
    r = ScanResult("http://target.example")
    assert burp.import_issues_into_result(r, BURP_ISSUES_XML) == 1
    f = r.findings[0]
    assert f.severity == "HIGH" and f.confidence == "确认"
    assert f.http_request.startswith("GET /item")


def test_burp_export_roundtrip():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "issues.xml")
        xml_text = burp.export_findings_to_burp_xml(make_result(), path)
        assert os.path.isfile(path)
        assert "SQL 注入" in xml_text
        issues = burp.import_burp_issues(path)       # 导出再导入往返
        assert len(issues) == 2
        by_name = {i.name: i for i in issues}
        assert by_name["SQL 注入"].severity == "High"       # CRITICAL→High
        assert by_name["SQL 注入"].confidence == "Certain"
        assert by_name["安全头缺失"].severity == "Low"
        assert "Authorization" in by_name["SQL 注入"].request  # 报文往返
        assert by_name["SQL 注入"].remediation               # 带修复建议


def test_burp_rejects_xxe_and_garbage():
    xxe = ('<?xml version="1.0"?><!DOCTYPE items [<!ENTITY x SYSTEM '
           '"file:///etc/passwd">]><items><item><url>&x;</url></item></items>')
    for bad in (xxe, "not xml at all <<<"):
        try:
            burp.parse_burp_xml(bad)
            raise AssertionError("应拒绝解析")
        except ValueError:
            pass


# ---------------------------------------------------------- 18 持续监控
def test_monitor_parse_interval():
    assert parse_interval(300) == 300
    assert parse_interval("30s") == 30
    assert parse_interval("5m") == 300
    assert parse_interval("1h") == 3600
    assert parse_interval("1d") == 86400
    for bad in ("abc", 0, -5, ""):
        try:
            parse_interval(bad)
            raise AssertionError(f"{bad!r} 应抛错")
        except ValueError:
            pass


def _finding(detail, sev="HIGH", url="http://t.example/a"):
    return {"category": "XSS", "severity": sev, "detail": detail, "url": url}


def test_monitor_diff_and_fingerprint():
    a, b, c = _finding("a"), _finding("b"), _finding("c")
    diff = diff_findings([a, b], [b, c])
    assert [f["detail"] for f in diff["new"]] == ["c"]
    assert [f["detail"] for f in diff["resolved"]] == ["a"]
    assert [f["detail"] for f in diff["unchanged"]] == ["b"]
    # fragment 差异不算新发现
    assert finding_fingerprint(_finding("a", url="http://t.example/a#x")) == \
        finding_fingerprint(_finding("a", url="http://t.example/a"))
    assert len(extract_findings([a, dict(a)])) == 1     # 轮内去重


def test_monitor_first_run_baseline_then_new_alert():
    rounds = [[_finding("old")], [_finding("old"), _finding("new!")],
              [_finding("old"), _finding("new!")]]
    alerts, sleeps = [], []
    mon = Monitor("http://t.example", lambda target: rounds.pop(0),
                  interval="5m",
                  on_new=lambda target, new: alerts.append((target, new)),
                  sleep_fn=sleeps.append)
    reports = mon.run(max_runs=3)
    assert reports[0]["new_count"] == 0                  # 首轮只建基线
    assert reports[0]["targets"]["http://t.example"]["baseline_count"] == 1
    assert reports[1]["new_count"] == 1                  # 第二轮新增 1
    assert reports[2]["new_count"] == 0                  # 无变化不告警
    assert len(alerts) == 1 and alerts[0][1][0]["detail"] == "new!"
    assert sleeps == [300, 300]                          # 轮间睡、末轮不睡


def test_monitor_alert_on_first_and_state_persistence():
    with tempfile.TemporaryDirectory() as tmp:
        state = os.path.join(tmp, "state.json")
        alerts = []
        mon = Monitor(["http://t.example"], lambda t: [_finding("a")],
                      alert_on_first=True, state_path=state,
                      on_new=lambda t, new: alerts.append(new))
        assert mon.run_once()["new_count"] == 1          # 首轮也告警
        assert os.path.isfile(state)
        # 新进程（新实例）读同一状态：存量不再当新增
        mon2 = Monitor(["http://t.example"], lambda t: [_finding("a")],
                       state_path=state,
                       on_new=lambda t, new: alerts.append(new))
        report = mon2.run_once()
        assert report["new_count"] == 0
        assert report["targets"]["http://t.example"]["first_run"] is False
        assert len(alerts) == 1


def test_monitor_scan_error_and_callback_error_isolated():
    def boom(target):
        raise RuntimeError("target down")

    errors = []
    mon = Monitor(["http://t.example"], boom,
                  on_error=lambda t, e: errors.append(str(e)))
    report = mon.run_once()                              # 不抛错
    assert report["errors"] and "target down" in report["errors"][0]["error"]
    assert errors == ["target down"]

    rounds = [[], [_finding("x")]]
    mon2 = Monitor(["http://t.example"], lambda t: rounds.pop(0),
                   on_new=lambda t, new: (_ for _ in ()).throw(ValueError("cb")))
    mon2.run_once()
    report2 = mon2.run_once()                            # 回调抛错不拖垮
    assert report2["new_count"] == 1
    assert any("on_new" in e["error"] for e in report2["errors"])


def test_monitor_accepts_scan_result_and_stop():
    mon = Monitor(["http://t.example"], lambda t: make_result(),
                  sleep_fn=lambda s: mon.stop())
    reports = mon.run()                                  # 睡时 stop → 只跑 1 轮
    assert len(reports) == 1
    assert reports[0]["targets"]["http://t.example"]["total"] == 2


# ---------------------------------------------------------- 19 Webhook
class FakePoster:
    """mock 发送层：记录调用，绝不真发。"""
    def __init__(self, status=200, body='{"errcode":0}'):
        self.calls, self.status, self.body = [], status, body

    def __call__(self, url, payload, headers, timeout):
        self.calls.append({"url": url, "payload": payload,
                           "headers": headers, "timeout": timeout})
        return self.status, self.body


def test_webhook_payload_shapes():
    ding = webhook.build_payload("dingtalk", "标题", "正文",
                                 at_mobiles=["13800000000"], at_all=True)
    assert ding["msgtype"] == "markdown"
    assert ding["markdown"] == {"title": "标题", "text": "正文"}
    assert ding["at"] == {"atMobiles": ["13800000000"], "isAtAll": True}
    feishu = webhook.build_payload("飞书", "标题", "正文")
    assert feishu["msg_type"] == "interactive"
    assert feishu["card"]["header"]["title"]["content"] == "标题"
    assert feishu["card"]["elements"][0]["content"] == "正文"
    wecom = webhook.build_payload("wecom", "标题", "正文")
    assert wecom["msgtype"] == "markdown" and "标题" in wecom["markdown"]["content"]
    generic = webhook.build_payload("generic", "标题", "正文")
    assert generic["title"] == "标题" and generic["source"] == "Webscanner"
    try:
        webhook.build_payload("sms", "t", "x")
        raise AssertionError("未知渠道应抛错")
    except ValueError:
        pass


def test_webhook_signing():
    ts, sign = webhook.sign_dingtalk("SECabc", timestamp_ms=1700000000000)
    expect = base64.b64encode(hmac.new(
        b"SECabc", b"1700000000000\nSECabc", hashlib.sha256).digest()).decode()
    import urllib.parse
    assert ts == 1700000000000
    assert urllib.parse.unquote_plus(sign) == expect
    url = webhook.signed_dingtalk_url(
        "https://oapi.dingtalk.com/robot/send?access_token=x", "SECabc",
        timestamp_ms=1700000000000)
    assert "timestamp=1700000000000" in url and "sign=" in url

    ts2, sign2 = webhook.sign_feishu("secret", timestamp=1700000000)
    expect2 = base64.b64encode(hmac.new(
        b"1700000000\nsecret", b"", hashlib.sha256).digest()).decode()
    assert (ts2, sign2) == (1700000000, expect2)
    payload = webhook.build_payload("feishu", "t", "x", secret="secret",
                                    timestamp=1700000000)
    assert payload["timestamp"] == "1700000000" and payload["sign"] == expect2


def test_webhook_send_mock_and_dry_run():
    poster = FakePoster()
    out = webhook.send_webhook("https://example.com/hook", channel="dingtalk",
                               title="t", text="x", secret="SECabc",
                               poster=poster, timestamp=1700000000000)
    assert out["ok"] and out["status"] == 200
    assert len(poster.calls) == 1
    assert "sign=" in poster.calls[0]["url"]             # 钉钉签名拼进 URL
    assert poster.calls[0]["payload"]["msgtype"] == "markdown"

    dry = webhook.send_webhook("https://example.com/hook", title="t",
                               text="x", poster=poster, dry_run=True)
    assert dry["ok"] and dry["dry_run"] and len(poster.calls) == 1  # 没真发

    fail = webhook.send_webhook("https://example.com/hook", title="t",
                                text="x", poster=FakePoster(status=500))
    assert not fail["ok"] and fail["error"] == "HTTP 500"

    def boom(url, payload, headers, timeout):
        raise OSError("conn refused")
    err = webhook.send_webhook("https://example.com/hook", title="t",
                               text="x", poster=boom)
    assert not err["ok"] and "conn refused" in err["error"]

    try:
        webhook.send_webhook("ftp://example.com/hook", title="t", text="x",
                             poster=poster)
        raise AssertionError("非 http URL 应抛错")
    except ValueError:
        pass


def test_webhook_notify_scan_result_and_new_findings():
    poster = FakePoster()
    out = webhook.notify_scan_result("https://example.com/hook",
                                     make_result(), channel="feishu",
                                     poster=poster)
    assert out["ok"]
    content = poster.calls[0]["payload"]["card"]["elements"][0]["content"]
    assert "target.example" in content and "CRITICAL 1" in content
    assert "SECRETTOKEN123" not in content               # 不带证据/报文
    assert "SQL 注入" in content

    poster2 = FakePoster()
    out2 = webhook.notify_new_findings(
        "https://example.com/hook", "http://t.example",
        [_finding("新增 XSS")], channel="dingtalk", poster=poster2)
    assert out2["ok"]
    assert "新增发现告警" in poster2.calls[0]["payload"]["markdown"]["title"]
    assert "新增 XSS" in poster2.calls[0]["payload"]["markdown"]["text"]

    summary = webhook.summarize_result(make_result(), min_severity="HIGH")
    assert summary["counts"]["LOW"] == 0                 # 门槛过滤
    assert summary["counts"]["CRITICAL"] == 1


def test_monitor_webhook_integration_mock():
    """18+19 联动：监控新增 → webhook 告警（全 mock）。"""
    poster = FakePoster()
    rounds = [[], [_finding("fresh")]]
    mon = Monitor(
        ["http://t.example"], lambda t: rounds.pop(0),
        on_new=lambda target, new: webhook.notify_new_findings(
            "https://example.com/hook", target, new,
            channel="generic", poster=poster))
    mon.run_once()
    assert poster.calls == []                            # 首轮基线不通知
    mon.run_once()
    assert len(poster.calls) == 1
    assert "fresh" in poster.calls[0]["payload"]["text"]


if __name__ == "__main__":
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except Exception as exc:                         # noqa: BLE001
            failed += 1
            print(f"FAIL {name}: {type(exc).__name__}: {exc}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
