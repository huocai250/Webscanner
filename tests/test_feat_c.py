"""
C 组功能测试（11 代理池 / 12 断点续扫 / 13 增量扫描 /
14 请求重放 / 23 误报标记）。

全部本地/mock：不发任何真实网络请求（健康检查与重放都注入 mock
sender/checker，扫描请求层用假 session）。运行：
    python -m pytest tests/test_feat_c.py -v
    python tests/test_feat_c.py          # 无 pytest 时亦可
"""
import argparse
import json
import os
import random
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests

from core.config import ScanConfig
from core.false_positive import (FalsePositiveStore, add_mark_fp_arguments,
                                 detail_template, fingerprint,
                                 handle_mark_fp_args, select_finding)
from core.incremental import (IncrementalStore, add_incremental_arguments,
                              apply_incremental_args, filter_changed,
                              normalize_page, page_hash)
from core.proxy_pool import (ProxyPool, add_proxy_arguments,
                             apply_proxy_args, load_proxy_file,
                             normalize_proxy, parse_proxy_list, redact_proxy)
from core.result import ScanResult
from core.resume import (Checkpoint, ResumeStore, add_resume_arguments,
                         apply_resume_args)
from core.scanner import BaseScanner, ScanContext
from utils.replay import (add_replay_arguments, extract_requests,
                          handle_replay_args, main as replay_main,
                          parse_raw_http_request, replay, replay_report,
                          summarize)


def _tmp(suffix=".db"):
    fd, path = tempfile.mkstemp(suffix=suffix)
    os.close(fd)
    os.unlink(path)
    return path


# ================= 11 代理池 =================

def test_proxy_normalize_and_parse():
    assert normalize_proxy("127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert normalize_proxy("socks5://u:p@h:1080") == "socks5://u:p@h:1080"
    assert normalize_proxy("") is None
    assert normalize_proxy("# comment") is None
    assert normalize_proxy("ftp://h:21") is None
    assert normalize_proxy("http://h:notaport") is None
    assert parse_proxy_list("http://a:1, http://b:2;http://a:1") == \
        ["http://a:1", "http://b:2"]
    assert parse_proxy_list(["127.0.0.1:8080", "127.0.0.1:8080"]) == \
        ["http://127.0.0.1:8080"]
    assert redact_proxy("http://user:secret@h:8080") == \
        "http://user:***@h:8080"


def test_proxy_file_loading():
    path = _tmp(".txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# 注释\nhttp://a:8080\n\n127.0.0.1:3128 # 行内注释\n")
    try:
        assert load_proxy_file(path) == \
            ["http://a:8080", "http://127.0.0.1:3128"]
        assert parse_proxy_list(path) == load_proxy_file(path)
    finally:
        os.unlink(path)


def test_proxy_round_robin_and_least_used():
    pool = ProxyPool(["http://a:1", "http://b:2", "http://c:3"])
    got = [pool.acquire().url for _ in range(6)]
    assert got == ["http://a:1", "http://b:2", "http://c:3"] * 2
    assert pool.proxies_for_request() == \
        {"http": "http://a:1", "https": "http://a:1"}

    pool2 = ProxyPool(["http://a:1", "http://b:2"], strategy="least_used")
    pool2.acquire()
    pool2.acquire()
    assert pool2.acquire().url == "http://a:1"   # 两者 uses 相同取先者

    pool3 = ProxyPool(["http://a:1", "http://b:2"], strategy="random",
                      rng=random.Random(42))
    assert pool3.acquire().url in ("http://a:1", "http://b:2")


def test_proxy_failure_cooldown_and_recovery():
    now = [1000.0]
    pool = ProxyPool(["http://a:1", "http://b:2"], max_failures=2,
                     cooldown=60, clock=lambda: now[0])
    pool.mark_failure("http://a:1", "boom")
    assert pool.acquire().url == "http://a:1"    # 未达阈值仍可用（轮转）
    pool.mark_failure("http://a:1", "boom again")
    # a 进冷却，后续只取 b
    assert {pool.acquire().url for _ in range(4)} == {"http://b:2"}
    stats = pool.stats()
    assert stats["available"] == 1 and stats["unhealthy"] == 1
    assert "boom again" in stats["proxies"][0]["last_error"]
    # 冷却结束自动恢复试用
    now[0] += 61
    assert "http://a:1" in {pool.acquire().url for _ in range(4)}
    # 成功清零连续失败
    pool.mark_success("http://a:1", latency_ms=12.5)
    entry = pool.entries[0]
    assert entry.consecutive_failures == 0 and entry.healthy is True
    assert entry.latency_ms == 12.5
    # 全部冷却 -> None（失败关闭信号）
    pool.mark_failure("http://a:1"); pool.mark_failure("http://a:1")
    pool.mark_failure("http://b:2"); pool.mark_failure("http://b:2")
    assert pool.acquire() is None
    assert pool.acquire(allow_cooling=True) is not None
    pool.revive()
    assert pool.acquire() is not None


def test_proxy_health_check_mock():
    def checker(entry, url, timeout):
        if "bad" in entry.url:
            raise ConnectionError("refused")
        return True, 5.0

    pool = ProxyPool(["http://good:1", "http://bad:2"], cooldown=30)
    stats = pool.health_check(checker=checker)
    assert stats["total"] == 2
    assert stats["healthy"] == 1 and stats["unhealthy"] == 1
    assert stats["available"] == 1
    # 不健康者被跳过
    assert {pool.acquire().url for _ in range(3)} == {"http://good:1"}


def test_proxy_from_config():
    # 只有单 --proxy：不建池，保持旧行为
    cfg = ScanConfig(target="http://t", proxy="http://127.0.0.1:8080")
    assert ProxyPool.from_config(cfg) is None
    # 显式池子 + 单代理合并去重
    cfg = ScanConfig(target="http://t", proxy="http://127.0.0.1:8080",
                     proxy_pool=["http://127.0.0.1:8081",
                                 "http://127.0.0.1:8080"])
    pool = ProxyPool.from_config(cfg)
    assert [e.url for e in pool.entries] == \
        ["http://127.0.0.1:8081", "http://127.0.0.1:8080"]
    # CLI 参数 -> cfg
    parser = argparse.ArgumentParser()
    add_proxy_arguments(parser)
    args = parser.parse_args(
        ["--proxy-pool", "http://a:1,http://b:2",
         "--proxy-strategy", "least_used"])
    cfg2 = ScanConfig(target="http://t")
    pool2 = apply_proxy_args(cfg2, args)
    assert len(pool2) == 2 and pool2.strategy == "least_used"
    assert cfg2.proxy_pool == ["http://a:1", "http://b:2"]


class _FakeResponse:
    def __init__(self, status=200, text="ok"):
        self.status_code = status
        self.text = text
        self.content = text.encode()
        self.headers = {}
        self.raw = None
        self.request = None
        self.reason = "OK"


class _FakeSession:
    """记录每次请求的 proxies；指定代理抛连接错误。"""

    def __init__(self, fail_proxies=()):
        self.calls = []
        self.fail_proxies = set(fail_proxies)

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        proxy = (kwargs.get("proxies") or {}).get("http")
        if proxy in self.fail_proxies:
            raise requests.ConnectionError(f"proxy down: {proxy}")
        return _FakeResponse()


def _scanner_with_pool(pool_urls, fake, **cfg_kwargs):
    cfg = ScanConfig(target="http://target.test", retries=0, **cfg_kwargs)
    if pool_urls:
        cfg.proxy_pool = pool_urls
    ctx = ScanContext(cfg, ScanResult(cfg.target))
    scanner = BaseScanner(ctx)
    scanner.thread_session = lambda: fake
    return scanner, ctx


def test_scanner_rotates_proxies_per_request():
    fake = _FakeSession()
    scanner, ctx = _scanner_with_pool(
        ["http://a:1", "http://b:2"], fake)
    try:
        for _ in range(4):
            assert scanner.get("http://target.test/") is not None
        used = [c[2]["proxies"]["http"] for c in fake.calls]
        assert used == ["http://a:1", "http://b:2"] * 2
        assert all(e.successes == 2 for e in ctx.proxy_pool.entries)
    finally:
        ctx.close()


def test_scanner_retries_via_next_proxy():
    fake = _FakeSession(fail_proxies={"http://a:1"})
    scanner, ctx = _scanner_with_pool(["http://a:1", "http://b:2"], fake)
    try:
        resp = scanner.get("http://target.test/")
        assert resp is not None and resp.status_code == 200
        used = [c[2]["proxies"]["http"] for c in fake.calls]
        assert used == ["http://a:1", "http://b:2"]   # 失败换下一个代理
        assert ctx.proxy_pool.entries[0].failures == 1
        assert ctx.proxy_pool.entries[1].successes == 1
    finally:
        ctx.close()


def test_scanner_fails_closed_when_pool_dead():
    fake = _FakeSession()
    scanner, ctx = _scanner_with_pool(
        ["http://a:1"], fake, proxy_max_failures=1, proxy_cooldown=3600)
    try:
        ctx.proxy_pool.mark_failure("http://a:1", "down")
        assert scanner.get("http://target.test/") is None
        assert fake.calls == []          # 绝不退回直连
    finally:
        ctx.close()


def test_scanner_without_pool_unchanged():
    fake = _FakeSession()
    scanner, ctx = _scanner_with_pool(None, fake)
    try:
        assert ctx.proxy_pool is None
        assert scanner.get("http://target.test/") is not None
        assert "proxies" not in fake.calls[0][2]
        # 调用方显式 proxies 时池子不插手
        scanner2, ctx2 = _scanner_with_pool(["http://a:1"], fake)
        try:
            scanner2.get("http://target.test/",
                         proxies={"http": "http://manual:9"})
            assert fake.calls[-1][2]["proxies"] == {"http": "http://manual:9"}
        finally:
            ctx2.close()
    finally:
        ctx.close()


# ================= 12 断点续扫 =================

def test_resume_task_lifecycle_and_crash_recovery():
    path = _tmp()
    store = ResumeStore(path)
    try:
        sid = store.create_scan("http://t", config={"threads": 5},
                                tasks=["crawler", "sqli", "xss"])
        assert store.get_scan(sid)["config"] == {"threads": 5}
        t1 = store.claim_next(sid)
        t2 = store.claim_next(sid)
        assert t1["task_key"] != t2["task_key"]     # 不重复领取
        store.mark_done(sid, t1["task_key"], result={"found": 1})
        # 模拟崩溃：t2 留在 running，重新打开后续扫
        store2 = ResumeStore(path)
        try:
            sid2 = store2.create_scan("http://t", resume_id=sid,
                                      tasks=["crawler", "sqli", "xss",
                                             "ssrf"])
            assert sid2 == sid
            assert store2.is_done(sid, t1["task_key"])   # 已完成不重跑
            assert store2.get_task(sid, t2["task_key"])["status"] == "pending"
            progress = store2.progress(sid)
            assert progress["total"] == 4 and progress["done"] == 1
            assert set(store2.remaining(
                sid, ["crawler", "sqli", "xss", "ssrf"])) == \
                {"sqli", "xss", "ssrf"} - {t1["task_key"]}
            # 失败重试：attempts 未达上限打回 pending
            task = store2.claim_next(sid)
            assert store2.mark_failed(sid, task["task_key"], "err",
                                      max_attempts=3) == "pending"
            task = store2.claim_next(sid)
            assert task["attempts"] >= 2
            assert store2.mark_failed(sid, task["task_key"], "err",
                                      max_attempts=1) == "failed"
            # 状态与发现
            store2.save_state(sid, "queue", ["/a", "/b"])
            assert store2.load_state(sid, "queue") == ["/a", "/b"]
            finding = {"category": "SQL 注入", "severity": "HIGH",
                       "detail": "id 参数", "url": "http://t/?id=1"}
            assert store2.record_finding(sid, finding) is True
            assert store2.record_finding(sid, finding) is False   # 去重
            assert len(store2.findings(sid)) == 1
            store2.finish_scan(sid)
            assert store2.get_scan(sid)["status"] == "done"
            assert [s["scan_id"] for s in store2.list_scans(status="done")] \
                == [sid]
        finally:
            store2.close()
    finally:
        store.close()
        os.unlink(path)


def test_resume_checkpoint_context_manager():
    path = _tmp()
    try:
        with Checkpoint(path, "http://t", tasks=["a", "b"]) as ck:
            sid = ck.scan_id
            task = ck.claim()
            ck.done(task)
            assert ck.progress()["done"] == 1
        store = ResumeStore(path)
        try:
            assert store.get_scan(sid)["status"] == "done"
        finally:
            store.close()
        # 中断：状态 interrupted，可凭 scan_id 续
        try:
            with Checkpoint(path, "http://t", tasks=["a"],
                            resume_id=sid) as ck:
                raise KeyboardInterrupt
        except KeyboardInterrupt:
            pass
        store = ResumeStore(path)
        try:
            assert store.get_scan(sid)["status"] == "interrupted"
        finally:
            store.close()
        # CLI 参数
        parser = argparse.ArgumentParser()
        add_resume_arguments(parser)
        args = parser.parse_args(["--checkpoint-db", path,
                                  "--checkpoint-id", sid])
        cfg = ScanConfig(target="http://t")
        opened = apply_resume_args(cfg, args)
        assert opened is not None and cfg.checkpoint_id == sid
        opened.close()
    finally:
        os.unlink(path)


# ================= 13 增量扫描 =================

def test_incremental_new_unchanged_changed():
    store = IncrementalStore(":memory:")
    page = "<html><title>首页</title><body>欢迎 v1.2</body></html>"
    v1 = store.check("http://t", "http://t/", page, status=200)
    assert v1.changed and v1.is_new and v1.reason == "new"
    v2 = store.check("http://t", "http://t/", page, status=200)
    assert not v2.changed and v2.reason == "unchanged"
    # 易变内容（csrf/时间戳/uuid）变化不算变化
    dynamic1 = ('<input name="csrf_token" value="abc123def456">'
                '<p>2026-12-26 01:00:00</p>'
                '<p>550e8400-e29b-41d4-a716-446655440000</p>正文')
    dynamic2 = ('<input name="csrf_token" value="zzz999yyy888">'
                '<p>2026-12-26 02:30:45</p>'
                '<p>123e4567-e89b-12d3-a456-426614174000</p>正文')
    assert normalize_page(dynamic1) == normalize_page(dynamic2)
    assert store.check("http://t", "http://t/dyn", dynamic1).changed
    assert not store.check("http://t", "http://t/dyn", dynamic2).changed
    # 正文实质变化 / 版本号变化 / 状态码变化都算变化
    assert store.check("http://t", "http://t/",
                       page.replace("v1.2", "v1.3"), status=200).changed
    v = store.check("http://t", "http://t/",
                    page.replace("v1.2", "v1.3"), status=403)
    assert v.changed and v.reason == "status"
    assert page_hash(page, status=200) != page_hash(page, status=403)
    # update=False 只比对不落库
    assert store.check("http://t", "http://t/new", "x",
                       update=False).is_new
    assert store.get("http://t", "http://t/new") is None
    store.close()


def test_incremental_conditional_prune_and_filter():
    path = _tmp()
    try:
        store = IncrementalStore(path, near_threshold=3)
        headers = {"ETag": '"abc"', "Last-Modified": "Wed, 01 Jan 2026",
                   "Content-Type": "text/html"}
        body = " ".join(f"word{i}" for i in range(200))
        store.check("http://t", "http://t/a", body, status=200,
                    headers=headers)
        assert store.conditional_headers("http://t", "http://t/a") == {
            "If-None-Match": '"abc"',
            "If-Modified-Since": "Wed, 01 Jan 2026"}
        # 304 直接未变
        resp = _FakeResponse(status=304, text="")
        verdict = store.check_response("http://t", "http://t/a", resp)
        assert not verdict.changed and verdict.reason == "not-modified"
        # 近似页面（改一个词）simhash 距离小 -> 未变
        verdict = store.check("http://t", "http://t/a",
                              body.replace("word0", "changed"),
                              status=200, headers=headers)
        assert not verdict.changed and verdict.reason == "near-duplicate"
        # 批量分拣 + 消失页面清理
        pages = [{"url": "http://t/a", "body": body, "status": 200,
                  "headers": headers},
                 {"url": "http://t/b", "body": "全新页面", "status": 200}]
        changed, unchanged = filter_changed(store, "http://t", pages)
        assert [p["url"] for p in changed] == ["http://t/b"]
        assert [p["url"] for p in unchanged] == ["http://t/a"]
        store.check("http://t", "http://t/gone", "旧页面")
        assert store.prune_missing(
            "http://t", ["http://t/a", "http://t/b"]) == ["http://t/gone"]
        assert store.stats("http://t")["pages"] == 2
        store.close()
        # CLI 参数
        parser = argparse.ArgumentParser()
        add_incremental_arguments(parser)
        args = parser.parse_args(["--incremental-db", path,
                                  "--incremental-near", "2"])
        cfg = ScanConfig(target="http://t")
        opened = apply_incremental_args(cfg, args)
        assert opened is not None and opened.near_threshold == 2
        opened.close()
    finally:
        os.unlink(path)


# ================= 14 请求重放 =================

_REPORT = {
    "meta": {"target": "https://example.test"},
    "findings": [
        {"category": "SQL 注入", "severity": "HIGH", "detail": "id 参数注入",
         "evidence": "You have an error in your SQL syntax near",
         "url": "https://example.test/item?id=1",
         "http": {
             "request": "GET /item?id=1%27 HTTP/1.1\n"
                        "Host: example.test\n"
                        "Cookie: session=abc\n"
                        "User-Agent: scanner\n",
             "response": "HTTP/1.1 500 Internal Server Error\n\nerr"}},
        {"category": "安全头缺失", "severity": "LOW", "detail": "无 CSP",
         "evidence": "", "url": "https://example.test/",
         "http": None},
        {"category": "XSS", "severity": "MEDIUM", "detail": "q 反射",
         "evidence": "<script>alert(1)</script>",
         "url": "https://example.test/search?q=x",
         "http": {
             "request": "POST /search HTTP/1.1\nHost: example.test\n"
                        "Content-Type: application/x-www-form-urlencoded\n"
                        "Content-Length: 13\n\nq=%3Cscript%3E",
             "response": "HTTP/1.1 200 OK\n\nok"}},
    ],
}


def test_replay_extract_from_report():
    reqs = extract_requests(_REPORT)
    assert len(reqs) == 3
    first = reqs[0]
    assert first.method == "GET"
    assert first.url == "https://example.test/item?id=1%27"  # scheme 取自报告目标
    assert first.headers["Cookie"] == "session=abc"
    assert "Host" not in first.headers
    assert first.expected_status == 500
    assert first.source == "raw"
    # 无报文退化为 URL GET
    assert reqs[1].source == "url" and reqs[1].method == "GET"
    # POST 体保留，Content-Length 剥掉重算
    assert reqs[2].method == "POST" and reqs[2].body == "q=%3Cscript%3E"
    assert "Content-Length" not in reqs[2].headers
    # 原始报文解析：绝对 URL 形式
    req = parse_raw_http_request(
        "GET http://h.test/x HTTP/1.1\nHost: h.test\n")
    assert req.url == "http://h.test/x"
    assert parse_raw_http_request("不是报文") is None
    # 脱敏输出
    assert first.to_dict()["headers"]["Cookie"] == "***"


def test_replay_verdicts_with_mock_sender():
    sent = []

    def sender(req):
        sent.append(req)
        if "item" in req.url:
            return {"status": 500,
                    "text": "You have an error in your SQL syntax near '1'"}
        return _FakeResponse(status=404, text="not found")

    results = replay_report(_REPORT, sender=sender)
    assert len(sent) == 3
    assert results[0].verdict == "confirmed"
    assert results[0].evidence_found and results[0].status_matched
    assert results[1].verdict == "not_reproduced"     # 404
    assert summarize(results)["total"] == 3
    # 按等级筛选
    high = replay_report(_REPORT, sender=sender, min_severity="HIGH")
    assert len(high) == 1 and high[0].request.category == "SQL 注入"
    # 白名单外不发送
    blocked = replay(extract_requests(_REPORT)[0], sender=sender,
                     allowed_hosts=["other.test"])
    assert blocked.verdict == "blocked"
    # dry-run 不发送
    before = len(sent)
    dry = replay(extract_requests(_REPORT)[0], sender=sender, dry_run=True)
    assert dry.verdict == "dry-run" and len(sent) == before
    # strip_auth 剥身份头
    captured = {}
    replay(extract_requests(_REPORT)[0],
           sender=lambda r: captured.update(headers=r.headers)
           or _FakeResponse(), strip_auth=True)
    assert "Cookie" not in captured["headers"]
    # 发送异常记 error 不抛
    def boom(req):
        raise ConnectionError("down")
    assert replay(extract_requests(_REPORT)[0],
                  sender=boom).verdict == "error"


def test_replay_cli_dry_run_and_handle():
    path = _tmp(".json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(_REPORT, fh, ensure_ascii=False)
    try:
        lines = []
        assert replay_main([path, "--list"], out=lines.append) == 0
        assert any("SQL 注入" in ln for ln in lines)
        assert any("未发送" in ln for ln in lines)
        # main 接入函数：无 --replay 返回 -1；有则 mock 发送
        parser = argparse.ArgumentParser()
        add_replay_arguments(parser)
        assert handle_replay_args(parser.parse_args([]),
                                  out=lambda *_: None) == -1
        lines = []
        args = parser.parse_args(["--replay", path, "--replay-index", "0"])
        rc = handle_replay_args(
            args, sender=lambda r: {"status": 500, "text": "err"},
            out=lines.append)
        assert rc == 0 and any("confirmed" in ln for ln in lines)
    finally:
        os.unlink(path)


# ================= 23 误报标记 =================

def _findings():
    return [
        {"category": "文件暴露", "severity": "HIGH", "confidence": "确认",
         "detail": "路径 /backup1.zip 可访问 (200, 1234 字节)",
         "url": "http://t/backup1.zip"},
        {"category": "文件暴露", "severity": "HIGH", "confidence": "确认",
         "detail": "路径 /backup2.zip 可访问 (200, 987 字节)",
         "url": "http://t/backup2.zip"},
        {"category": "文件暴露", "severity": "HIGH", "confidence": "确认",
         "detail": "路径 /backup3.zip 可访问 (200, 555 字节)",
         "url": "http://other.test/backup3.zip"},
        {"category": "SQL 注入", "severity": "CRITICAL", "confidence": "确认",
         "detail": "id 参数注入", "url": "http://t/?id=1"},
    ]


def test_fp_mark_and_same_class_downgrade():
    store = FalsePositiveStore(":memory:")
    findings = _findings()
    assert detail_template(findings[0]["detail"]) == \
        detail_template(findings[1]["detail"])
    rule = store.mark(findings[0], reason="软404误报")
    assert rule.id is not None and rule.scope == "category_detail"
    kept, affected = store.apply(_findings())
    actions = {(a["url"], a["action"]) for a in affected}
    assert ("http://t/backup1.zip", "suppress") in actions      # 精确抑制
    assert ("http://t/backup2.zip", "downgrade") in actions     # 同类降级
    # 不同主机同模板不降级（防跨站误伤），不同分类不动
    assert all(a["url"] != "http://other.test/backup3.zip"
               for a in affected)
    assert len(kept) == 3
    downgraded = [f for f in kept if f["url"].endswith("backup2.zip")][0]
    assert downgraded["severity"] == "MEDIUM"                   # HIGH 降一档
    assert downgraded["confidence"] == "疑似"
    assert downgraded["downgraded_from"] == "HIGH"
    assert "软404误报" in downgraded["false_positive_note"]
    sqli = [f for f in kept if f["category"] == "SQL 注入"][0]
    assert sqli["severity"] == "CRITICAL"
    # 命中计数落库；撤销后不再生效
    assert store.rules()[0].hits == 2
    assert store.unmark(rule.id) is True
    kept2, affected2 = store.apply(_findings())
    assert len(kept2) == 4 and affected2 == []
    store.close()


def test_fp_scopes_and_result_apply():
    store = FalsePositiveStore(":memory:")
    findings = _findings()
    # exact：只抑制本条，同类不降级
    store.mark(findings[0], scope="exact")
    kept, affected = store.apply(_findings())
    assert len(kept) == 3
    assert [a["action"] for a in affected] == ["suppress"]
    # category_host：同主机同分类全降级（含不同描述）
    store2 = FalsePositiveStore(":memory:")
    store2.mark(findings[0], scope="category_host")
    extra = {"category": "文件暴露", "severity": "MEDIUM",
             "confidence": "确认", "detail": "完全不同的描述",
             "url": "http://t/other"}
    kept, affected = store2.apply(_findings() + [extra])
    assert ("http://t/other", "downgrade") in \
        {(a["url"], a["action"]) for a in affected}
    # 套用到 ScanResult 对象
    result = ScanResult("http://t", min_severity="INFO")
    result.add("文件暴露", "HIGH", findings[0]["detail"],
               url=findings[0]["url"])
    result.add("文件暴露", "HIGH", findings[1]["detail"],
               url=findings[1]["url"])
    stats = store.apply_to_result(result)
    assert stats["suppressed"] == 1
    assert len(result.findings) == 1
    store.close()
    store2.close()


def test_fp_cli_mark_in_report():
    report_path = _tmp(".json")
    db_path = _tmp()
    report = {"meta": {"target": "http://t"},
              "summary": {"HIGH": 3, "CRITICAL": 1},
              "findings": _findings()}
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False)
    try:
        # 定位方式：下标 / 指纹前缀 / 关键词
        assert select_finding(_findings(), "0") == 0
        assert select_finding(_findings(),
                              fingerprint(_findings()[3])[:8]) == 3
        assert select_finding(_findings(), "SQL") == 3
        assert select_finding(_findings(), "不存在的词") is None

        parser = argparse.ArgumentParser()
        add_mark_fp_arguments(parser)
        assert handle_mark_fp_args(parser.parse_args([]),
                                   out=lambda *_: None) == -1
        lines = []
        args = parser.parse_args(
            ["--mark-fp", "0", "--fp-report", report_path,
             "--fp-db", db_path, "--fp-reason", "软404"])
        assert handle_mark_fp_args(args, out=lines.append) == 0
        assert any("抑制 1 条" in ln and "降级 1 条" in ln for ln in lines)
        with open(report_path, encoding="utf-8") as fh:
            updated = json.load(fh)
        assert len(updated["findings"]) == 3
        assert updated["summary"]["HIGH"] == 1     # 一条抑制一条降为 MEDIUM
        assert updated["summary"]["MEDIUM"] == 1
        assert updated["false_positive"][0]["reason"] == "软404"
        # 列规则 / 删规则
        lines = []
        args = parser.parse_args(["--list-fp", "--fp-db", db_path])
        assert handle_mark_fp_args(args, out=lines.append) == 0
        assert any("文件暴露" in ln for ln in lines)
        args = parser.parse_args(["--unmark-fp", "1", "--fp-db", db_path])
        assert handle_mark_fp_args(args, out=lambda *_: None) == 0
        lines = []
        args = parser.parse_args(["--list-fp", "--fp-db", db_path])
        handle_mark_fp_args(args, out=lines.append)
        assert any("为空" in ln for ln in lines)
    finally:
        os.unlink(report_path)
        if os.path.exists(db_path):
            os.unlink(db_path)


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"PASS {name}")
            except Exception as exc:                    # noqa: BLE001
                failures += 1
                print(f"FAIL {name}: {type(exc).__name__}: {exc}")
    raise SystemExit(1 if failures else 0)
