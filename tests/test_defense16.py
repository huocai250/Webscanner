"""防御侧16项回归测试（不涉及旧12利用模块）。"""
import os
import time

import pytest

from core.config import ScanConfig
from core.false_positive import FalsePositiveStore, detail_template
from core.result import ScanResult, infer_confidence
from core.scanner import ScanContext, BaseScanner, body_similarity, run_with_deadline
from modules.crawler import normalize_url, extract_js_routes


def test_infer_confidence():
    assert infer_confidence("SQL注入", "报错注入", "HTTP 500 响应含 SQL syntax") == "确认"
    assert infer_confidence("组件漏洞", "Apache 版本 2.4.49 存在 CVE", "") == "疑似"
    assert infer_confidence("信息收集", "指纹识别", "banner: nginx") == "疑似"
    assert infer_confidence("SSRF", "OOB 回连命中", "dnslog 回连") == "确认"
    assert infer_confidence("信息收集", "x", "", severity="INFO") == "信息"
    r = ScanResult("t")
    r.add("组件漏洞", "HIGH", "某组件版本过低")
    assert r.findings[0].confidence == "疑似"


def test_tag_upgrade_keeps_only_highest_and_aggregated_confidence():
    r = ScanResult("t")
    r.add("安全头缺失", "LOW", "缺 X", tag="hdr:x")
    r.add("安全头缺失", "MEDIUM", "缺 X（更准）", tag="hdr:x")
    assert len(r.findings) == 1 and r.findings[0].severity == "MEDIUM"
    r2 = ScanResult("t")
    r2.add("XSS", "HIGH", "反射", evidence="", url="http://a/1")
    r2.add("XSS", "HIGH", "反射", evidence="HTTP 200 回显 payload",
           url="http://a/2", confidence="确认")
    agg = r2.aggregated()[0]
    assert agg["confidence"] == "确认" and "回显" in agg["evidence"]


def test_fp_template_expiry_category_confirm_and_seen_union(tmp_path):
    assert detail_template("/backup1.zip 暴露") == detail_template("/backup2.zip 暴露")
    assert detail_template("/admin 暴露") != detail_template("/backup 暴露")
    store = FalsePositiveStore(str(tmp_path / "fp.db"))
    f = {"category": "文件暴露", "detail": "/backup1.zip 暴露",
         "url": "http://a/backup1.zip", "severity": "HIGH"}
    store.mark(f, reason="软404")
    with pytest.raises(ValueError):
        store.mark(f, scope="category")
    r = ScanResult("t")
    r._seen.add(("历史", "HIGH", "旧", "http://a/old"))
    r.add("文件暴露", "HIGH", "/backup1.zip 暴露", url="http://a/backup1.zip")
    out = store.apply_to_result(r)
    assert out["suppressed"] == 1
    assert ("历史", "HIGH", "旧", "http://a/old") in r._seen
    assert r.false_positive_audit
    # 过期规则不套用
    store2 = FalsePositiveStore(str(tmp_path / "fp2.db"))
    store2.mark(f, ttl_days=-1)
    kept, affected = store2.apply([dict(f)])
    assert len(kept) == 1 and not affected
    store.close(); store2.close()


def test_fp_default_apply_and_no_fp(tmp_path, monkeypatch):
    from core import engine
    db = tmp_path / "fp.db"
    store = FalsePositiveStore(str(db))
    store.mark({"category": "文件暴露", "detail": "/x.zip 暴露",
                "url": "http://a/x.zip", "severity": "HIGH"})
    store.close()
    monkeypatch.setattr("core.false_positive.default_path", lambda: str(db))
    cfg = ScanConfig(target="http://a")
    r = ScanResult("http://a")
    r.add("文件暴露", "HIGH", "/x.zip 暴露", url="http://a/x.zip")
    engine._apply_false_positives(cfg, r)
    assert len(r.findings) == 0
    cfg.no_fp = True
    r.add("文件暴露", "HIGH", "/y.zip 暴露", url="http://a/y.zip")
    engine._apply_false_positives(cfg, r)
    assert len(r.findings) == 1


def test_soft404_similarity_same_truncation():
    a = "<html><title>404</title>" + "不存在页面 " * 500 + "</html>"
    b = "<html><title>404</title>" + "不存在页面 " * 500 + "尾巴不同" * 100
    assert body_similarity(a, b) > 0.88
    assert body_similarity(a, "<html>完全不同的真页面内容</html>") < 0.5


def test_crawler_normalize_and_js_routes():
    assert normalize_url("HTTP://A.com:80/x/?b=2&a=1#frag") == \
        normalize_url("http://a.com/x?a=1&b=2")
    routes = extract_js_routes(
        "fetch('/api/users?id=1'); fetch(\"https://evil.com/api/x\")",
        "http://a.com/")
    assert any("/api/users" in r for r in routes)
    assert not any("evil.com" in r for r in routes)


def test_run_with_deadline_and_map_timeout():
    done, val = run_with_deadline(lambda: 42, 2)
    assert done and val == 42
    done, _ = run_with_deadline(lambda: time.sleep(2), 0.1)
    assert not done


def test_resume_incremental(tmp_path):
    from core.resume import ResumeStore
    store = ResumeStore(str(tmp_path / "ck.db"))
    sid = store.create_scan("http://a", tasks=["m1"])
    f = {"category": "XSS", "severity": "HIGH", "detail": "d",
         "url": "http://a/1", "evidence": "", "confidence": "疑似"}
    assert store.record_finding(sid, f) is True
    assert store.record_finding(sid, f) is False
    assert store.save_state(sid, "ctx", {"a": 1, "b": 2}) is True
    assert store.save_state(sid, "ctx", {"b": 2, "a": 1}) is False
    store.close()


def test_prefilter_stats_and_dsl_unknown():
    from core.poc_prefilter import prefilter_templates
    templates = [{"id": "generic-1", "info": {"name": "g", "tags": []}},
                 {"id": "wp-1", "info": {"name": "wordpress x", "tags": ["wordpress"]}}]
    res = prefilter_templates(templates, [{"name": "nginx"}], mode="strict",
                              emit_log=False)
    assert res.stats["skipped"] >= 0 and "skipped_reasons" in res.stats
    from core.poc_engine import dsl_unknown_field_stats
    stats = dsl_unknown_field_stats(templates)
    assert stats["templates_total"] == 2


def test_config_new_knobs():
    cfg = ScanConfig(target="http://a")
    assert cfg.max_response_bytes == 5 * 1024 * 1024
    assert cfg.retry_non_idempotent is False
    assert cfg.block_circuit_threshold == 20
    assert cfg.no_fp is False
