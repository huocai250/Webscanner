"""
优化项 C 组测试：1 真实场景回归与误报量化 + 10 Web UI 升级。

快测原则：评分/筛选/视图用纯函数与 mock scanner；真实扫描只跑
小子集（vuln 的 xss 单模块 + trap 的 xss/misconfig），完整回归
手动跑 python tools/regression.py。Flask 未装时路由测试 skip，
纯函数逻辑照测。
运行: python -m pytest tests/test_opt_c.py -v
"""
import json
import os
import sys
import urllib.request

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import regression as reg  # noqa: E402
from webui.results import (filter_findings, findings_facets, module_of,  # noqa: E402
                           queue_view, render_inline_preview,
                           render_preview_page)

FINDINGS = [
    {"category": "SQL 注入", "severity": "CRITICAL", "confidence": "确认",
     "detail": "[报错注入] 参数 'id' 存在 SQL 注入", "evidence": "payload='",
     "url": "http://127.0.0.1/sqli/error?id=1"},
    {"category": "XSS", "severity": "HIGH", "confidence": "确认",
     "detail": "[反射型XSS] 参数 'q' 未过滤直接输出", "evidence": "",
     "url": "http://127.0.0.1/xss?q=hello"},
    {"category": "SSTI", "severity": "CRITICAL", "confidence": "确认",
     "detail": "[模板注入] 参数 'name'", "evidence": "",
     "url": "http://127.0.0.1/ssti?name=guest"},
    {"category": "安全头缺失", "severity": "LOW", "confidence": "确认",
     "detail": "缺少 X-Frame-Options", "evidence": "",
     "url": "http://127.0.0.1/"},
]


# ============================================================ 1 回归框架
def test_scenarios_cover_vuln_safe_trap():
    scenarios = reg.builtin_scenarios()
    kinds = {s.kind for s in scenarios}
    assert {"vuln", "safe", "trap"} <= kinds
    assert len(scenarios) >= 4                      # 另有 spa-trap/mixed
    vuln = next(s for s in scenarios if s.kind == "vuln")
    assert len(vuln.expected) >= 5
    for s in scenarios:
        if s.is_negative:
            assert s.negative_checks > 0            # TN 口径有声明


def _fetch(base, path):
    with urllib.request.urlopen(base + path, timeout=5) as r:
        return r.status, r.read().decode("utf-8", "replace")


def test_builtin_sites_bait_and_vuln_markers():
    by_kind = {s.kind: s for s in reg.builtin_scenarios()}
    with reg.serve_scenario(by_kind["trap"]) as base:
        assert base.startswith("http://127.0.0.1:")
        _st, body = _fetch(base, "/?q=<script>alert(1)</script>")
        for bait in ("49", "Error", "MySQL", "{{7*7}}", "DEBUG = True",
                     "Index of /"):
            assert bait in body, bait
        assert "<script>alert(1)</script>" not in body   # 反射已转义
        assert "&lt;script&gt;" in body
    with reg.serve_scenario(by_kind["safe"]) as base:
        _st, body = _fetch(base, "/search?q=<b>x</b>")
        assert "<b>x</b>" not in body and "&lt;b&gt;" in body
        with pytest.raises(urllib.error.HTTPError) as e:
            _fetch(base, "/.env")
        assert e.value.code == 404
    with reg.serve_scenario(by_kind["vuln"]) as base:
        _st, body = _fetch(base, "/xss?q=<script>alert(1)</script>")
        assert "<script>alert(1)</script>" in body       # 真反射
        _st, body = _fetch(base, "/ssti?name={{123*456}}")
        assert str(123 * 456) in body                    # 真求值
        _st, body = _fetch(base, "/.env")
        assert "DB_PASSWORD=" in body
    with reg.serve_scenario(by_kind["spa-trap"]) as base:
        st, body = _fetch(base, "/.env")                 # 捕获式 200 壳
        assert st == 200 and "DB_PASSWORD" not in body


def test_evaluate_tp_fn_fp_tn():
    vuln = next(s for s in reg.builtin_scenarios() if s.kind == "vuln")
    score = reg.evaluate(vuln, FINDINGS)
    assert score["tp"] == 3                            # sqli/xss/ssti
    assert score["fn"] == 3                            # env/git/目录列表漏报
    assert {m["id"] for m in score["missed"]} == \
        {"env-exposed", "git-head", "dir-listing"}
    assert score["fp"] == 0
    assert score["ignored_findings"] == 1               # 安全头类不进误报率
    assert score["detection_rate"] == 0.5

    trap = next(s for s in reg.builtin_scenarios() if s.kind == "trap")
    clean = reg.evaluate(trap, [])
    assert clean["fp"] == 0 and clean["tn"] == trap.negative_checks
    assert clean["false_positive_rate"] == 0.0
    dirty = reg.evaluate(trap, FINDINGS[:1])            # 陷阱站报 SQLi = FP
    assert dirty["fp"] == 1 and dirty["tn"] == trap.negative_checks - 1
    assert dirty["false_positive_rate"] == \
        round(1 / trap.negative_checks, 4)
    assert dirty["false_positives"][0]["category"] == "SQL 注入"


def test_run_regression_mock_and_outputs(tmp_path):
    scenarios = [s for s in reg.builtin_scenarios()
                 if s.name in ("vuln", "trap")]
    canned = iter([(FINDINGS, 42), ([], 7)])            # vuln 命中 3/6，trap 干净
    report = reg.run_regression(scenarios,
                                scanner=lambda t, m: next(canned))
    agg = report["aggregate"]
    assert agg["tp"] == 3 and agg["fn"] == 3 and agg["fp"] == 0
    assert agg["detection_rate"] == 0.5
    assert agg["false_positive_rate"] == 0.0
    assert agg["negative_scenarios"] == 1
    assert agg["negative_scenarios_with_fp"] == 0
    assert len(agg["missed"]) == 3
    md = reg.render_markdown(report)
    assert "检出率" in md and "误报率" in md and "| vuln |" in md
    assert "漏报清单" in md
    json_path, md_path = reg.write_outputs(report, str(tmp_path))
    data = json.load(open(json_path, encoding="utf-8"))
    assert data["aggregate"]["tp"] == 3
    assert "量化表" in open(md_path, encoding="utf-8").read()


def test_run_regression_scanner_error_recorded():
    trap = [s for s in reg.builtin_scenarios() if s.name == "trap"]

    def boom(target, modules):
        raise RuntimeError("scan exploded")

    report = reg.run_regression(trap, scanner=boom)
    row = report["scenarios"][0]
    assert "scan exploded" in row["error"] and row["fp"] == 0


def test_real_scan_subset_vuln_xss_and_trap_clean():
    """真实模块小子集：vuln 直达 /xss 应检出，trap 不应误报。"""
    vuln = reg.Scenario(
        name="vuln-xss", kind="vuln", description="直达反射 XSS",
        target_path="/xss?q=hello", modules=("xss",),
        expected=(reg.Expectation("xss", "反射型 XSS", ("反射型XSS",),
                                  "/xss", "XSS"),))
    trap = reg.Scenario(
        name="trap-sub", kind="trap", description="陷阱页子集",
        target_path="/?q=hello", modules=("xss", "misconfig"),
        negative_checks=4)
    report = reg.run_regression([vuln, trap], timeout=3.0)
    rows = {r["name"]: r for r in report["scenarios"]}
    assert rows["vuln-xss"]["tp"] == 1, rows["vuln-xss"]
    assert rows["trap-sub"]["fp"] == 0, rows["trap-sub"]["false_positives"]


def test_lab_reuse_scenarios_if_present():
    lab_dir = os.environ.get(
        "WEBSCANNER_LAB_DIR",
        os.path.expanduser("~/workspace/webscanner-lab"))
    if not os.path.isfile(os.path.join(lab_dir, "lab.py")):
        pytest.skip("外部靶场不存在")
    scenarios = reg.lab_scenarios(lab_dir)
    assert [s.name for s in scenarios] == ["lab-vuln", "lab-trap", "lab-safe"]
    handler = reg.load_lab_handler(lab_dir)             # 只读导入，不改 lab
    assert handler is not None
    with reg.serve_scenario(scenarios[1]) as base:
        _st, body = _fetch(base, "/trap?q=hello")
        assert "49" in body and "MySQL" in body


# ============================================================ 10 Web UI
def test_filter_findings_by_severity_module_query():
    page, total = filter_findings(FINDINGS, severity="critical")
    assert total == 2 and all(f["severity"] == "CRITICAL" for f in page)
    page, total = filter_findings(FINDINGS, severity="HIGH,CRITICAL",
                                  module="xss")
    assert total == 2                                   # XSS + SSTI 同归 xss
    assert {f["module"] for f in page} == {"xss"}
    page, total = filter_findings(FINDINGS, module="sqli")
    assert total == 1 and page[0]["category"] == "SQL 注入"
    page, total = filter_findings(FINDINGS, min_severity="high")
    assert total == 3
    page, total = filter_findings(FINDINGS, query="反射")
    assert total == 1
    page, total = filter_findings(FINDINGS, category="xss")
    assert total == 1
    page, total = filter_findings(FINDINGS, limit=2, offset=1)
    assert total == 4 and len(page) == 2
    assert page[0]["severity"] in ("CRITICAL", "HIGH")  # 严重度降序
    with pytest.raises(ValueError):
        filter_findings(FINDINGS, severity="urgent")
    assert module_of({"category": "越权访问"}) == "authz"
    assert module_of({"category": "未知类别"}) == "other"
    assert module_of({"category": "XSS", "module": "custom"}) == "custom"


def test_findings_facets():
    facets = findings_facets(FINDINGS)
    assert facets["severity"]["CRITICAL"] == 2
    assert facets["severity"]["INFO"] == 0
    assert facets["module"] == {"sqli": 1, "xss": 2, "headers": 1}
    assert facets["category"]["XSS"] == 1


def test_queue_view_positions_and_timing():
    counts = {"queued": 1, "running": 1, "done": 1, "error": 0,
              "cancelled": 0, "max_concurrent": 2, "max_queue": 20}
    jobs = [
        {"id": "a" * 12, "status": "running", "position": None,
         "percent": 25, "queued_at": 100.0, "started_at": 110.0,
         "finished_at": None, "progress": {"done": 1, "total": 4}},
        {"id": "b" * 12, "status": "queued", "position": 2,
         "percent": 0, "queued_at": 120.0, "started_at": None,
         "finished_at": None, "progress": {"done": 0, "total": 0}},
    ]
    view = queue_view(counts, jobs, now=160.0)
    assert view["counts"] == counts                     # 兼容旧结构
    running, queued = view["jobs"]
    assert running["state_label"] == "运行中"
    assert running["wait_seconds"] == 10.0
    assert running["run_seconds"] == 50.0
    assert running["progress_bar"] == 25
    assert queued["state_label"] == "排队中（第 2 位）"
    assert queued["ahead"] == 1 and queued["wait_seconds"] == 40.0
    assert "运行 1/2" in view["summary"] and "排队 1/20" in view["summary"]


def test_taskqueue_snapshot_timing_fields():
    from webui.taskqueue import Job
    job = Job({"target": "http://127.0.0.1"}, job_id="c" * 12)
    snap = job.snapshot(position=3, now=job.queued_at + 5)
    assert snap["position"] == 3 and snap["ahead"] == 2
    assert snap["wait_seconds"] == 5.0 and snap["run_seconds"] is None
    job.status = "running"
    job.started_at = job.queued_at + 5
    snap = job.snapshot(now=job.queued_at + 17)
    assert snap["wait_seconds"] == 5.0 and snap["run_seconds"] == 12.0
    assert snap["ahead"] == 0


def test_preview_pages_escape_and_sandbox():
    page = render_preview_page("a" * 12, "/report/" + "a" * 12, 3)
    assert '<iframe src="/report/' in page and 'sandbox=""' in page
    assert "发现 3 项" in page
    evil = render_preview_page('"><script>x</script>', 'x" onload="y')
    assert "<script>x</script>" not in evil
    inline = render_inline_preview(
        "b" * 12, [{**FINDINGS[1], "detail": "<script>alert(1)</script>"}],
        target="http://127.0.0.1")
    assert "<script>alert(1)</script>" not in inline
    assert "&lt;script&gt;" in inline and "xss" in inline   # 模块列


def test_webui_wiring_source():
    src = open(os.path.join(ROOT, "webui", "app.py"),
               encoding="utf-8").read()
    for needle in ('@app.route("/queue")', '@app.route("/results/<sid>")',
                   '@app.route("/api/results/<sid>")',
                   '@app.route("/preview/<sid>")',
                   '@app.route("/report/<sid>/preview")',
                   "queue_view", "filter_findings", "applyFilter",
                   "preview_url", "f_sev", "f_mod"):
        assert needle in src, needle


def test_webui_endpoints_flask(tmp_path, monkeypatch):
    pytest.importorskip("flask")
    monkeypatch.delenv("WVS_TOKEN", raising=False)
    import webui.app as webapp
    from core.result import ScanResult

    sid = "0123456789ab"
    result = ScanResult("http://127.0.0.1")
    for f in FINDINGS:
        result.add(f["category"], f["severity"], f["detail"],
                   evidence=f["evidence"], url=f["url"])
    webapp.SCANS[sid] = {"q": None, "result": result, "done": True,
                         "touched": 0}
    monkeypatch.setattr(webapp, "REPORT_DIR", str(tmp_path))
    (tmp_path / f"report_{sid}.html").write_text(
        "<html><body>full report</body></html>", encoding="utf-8")
    client = webapp.app.test_client()
    try:
        q = client.get("/queue").get_json()
        assert "counts" in q and "jobs" in q and "summary" in q

        r = client.get(f"/results/{sid}?severity=CRITICAL").get_json()
        assert r["total"] == 2 and r["total_findings"] == 4
        assert r["facets"]["module"]["xss"] == 2
        r = client.get(f"/api/results/{sid}?module=sqli").get_json()
        assert r["total"] == 1 and r["findings"][0]["module"] == "sqli"
        assert client.get(f"/results/{sid}?severity=nope").status_code == 400
        assert client.get("/results/ffffffffffff").status_code == 404
        assert client.get("/results/nothex").status_code == 404

        preview = client.get(f"/preview/{sid}")
        assert preview.status_code == 200
        assert b"<iframe" in preview.data and b"sandbox" in preview.data
        assert client.get(f"/report/{sid}/preview").status_code == 200
        assert client.get("/preview/ffffffffffff").status_code == 404

        # 无报告文件时退化为内嵌表格预览
        (tmp_path / f"report_{sid}.html").unlink()
        inline = client.get(f"/preview/{sid}")
        assert inline.status_code == 200
        assert "内嵌".encode() in inline.data
    finally:
        webapp.SCANS.pop(sid, None)
