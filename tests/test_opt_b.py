"""
优化 B 组测试：4 扫描对比报告 diff / 11 插件市场闭环。
全部本地临时目录 / mock fetcher，无外网。

运行: python -m pytest tests/test_opt_b.py -v
"""
import hashlib
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def F(category="SQL注入", severity="HIGH", detail="参数 id 存在注入",
      url="http://example.com/item?id=1", **kw):
    d = {"category": category, "severity": severity, "confidence": "确认",
         "detail": detail, "evidence": "", "url": url,
         "time": "2026-12-25T10:00:00"}
    d.update(kw)
    return d


def report(findings, target="http://example.com", score=50,
           scan_time="2026-12-25T10:00:00"):
    """utils/report.py:save_json 的报告形态。"""
    return {"meta": {"tool": "v14.5.0", "target": target,
                     "scan_time": scan_time, "risk_score": score,
                     "risk_grade": "高危"},
            "summary": {}, "chains": [], "loot": {}, "aggregated": [],
            "findings": findings}


# ================================================================ 4 diff
def test_diff_added_fixed_persistent():
    from core.diff_report import diff
    old = report([F(), F(category="XSS", detail="反射型 XSS",
                         url="http://example.com/s?q=1"),
                  F(category="安全头缺失", severity="LOW",
                    detail="缺 X-Frame-Options", url="http://example.com/")])
    new = report([F(severity="CRITICAL"),          # 同指纹，等级升了
                  F(category="安全头缺失", severity="LOW",
                    detail="缺 X-Frame-Options", url="http://example.com/"),
                  F(category="目录遍历", detail="../ 可读 /etc/passwd",
                    url="http://example.com/down?f=1")],
                 score=70, scan_time="2026-12-26T10:00:00")
    d = diff(old, new)
    s = d["summary"]
    assert (s["old_total"], s["new_total"]) == (3, 3)
    assert (s["added"], s["fixed"], s["persistent"], s["net"]) == (1, 1, 2, 0)
    assert [e["category"] for e in d["added"]] == ["目录枚举"]  # 分类规范化
    assert [e["category"] for e in d["fixed"]] == ["XSS"]
    changed = [e for e in d["persistent"] if e["severity_changed"]]
    assert len(changed) == 1
    assert changed[0]["previous_severity"] == "HIGH"
    assert changed[0]["severity"] == "CRITICAL"
    assert s["by_severity"]["added"]["HIGH"] == 1
    assert d["meta"]["old"]["risk_score"] == 50
    assert d["meta"]["new"]["risk_score"] == 70
    assert all(len(e["fingerprint"]) == 16
               for e in d["added"] + d["fixed"] + d["persistent"])


def test_diff_volatile_detail_not_misjudged():
    """时间/时间戳/UUID/随机 token/耗时/探针标记变化不应误判为新增+已修复。"""
    from core.diff_report import diff, finding_fingerprint, normalize_detail
    variants = [
        ("检测时间 2026-12-25T10:00:00 响应 123ms",
         "检测时间 2026-12-26T23:59:59 响应 987ms"),
        ("时间戳 1767225600 命中", "时间戳 1767312000 命中"),
        ("会话 550e8400-e29b-41d4-a716-446655440000 有效",
         "会话 6ba7b810-9dad-11d1-80b4-00c04fd430c8 有效"),
        ("token=abc123def456 回显", "token=zzz999yyy888 回显"),
        ("探针 wvs_a1b2c3d4 被回显", "探针 wvs_x9y8z7w6 被回显"),
        ("哈希 deadbeefcafebabe1234567890abcdef",
         "哈希 0123456789abcdeffedcba9876543210"),
        ("随机串 Ab3dEf6hIjKlMnOpQrStUv 回显",
         "随机串 Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk 回显"),
        ("耗时: 1.25s 超时", "耗时: 3.75s 超时"),
    ]
    for a, b in variants:
        assert normalize_detail(a) == normalize_detail(b), (a, b)
        assert finding_fingerprint(F(detail=a)) == \
            finding_fingerprint(F(detail=b))
    old = report([F(detail=a) for a, _ in variants])
    # 每条 detail 语义不同但各自只变易变部分；URL 相同靠 detail 区分
    new = report([F(detail=b) for _, b in variants])
    d = diff(old, new)
    assert d["summary"]["added"] == 0 and d["summary"]["fixed"] == 0
    assert d["summary"]["persistent"] == len(variants)


def test_diff_meaningful_difference_kept():
    """有语义的数字（CVE/状态码/版本/路径）不能被归一化抹掉。"""
    from core.diff_report import finding_fingerprint
    pairs = [
        (F(detail="CVE-2024-12345 未修复"), F(detail="CVE-2024-99999 未修复")),
        (F(detail="返回状态码 200"), F(detail="返回状态码 403")),
        (F(detail="Apache 2.4.49"), F(detail="Apache 2.4.50")),
        (F(url="http://example.com/admin"), F(url="http://example.com/login")),
        (F(category="XSS"), F(category="SQL注入")),
        (F(module="sqli"), F(module="xss")),   # 带 module 时参与指纹
    ]
    for a, b in pairs:
        assert finding_fingerprint(a) != finding_fingerprint(b), (a, b)


def test_diff_url_normalization():
    from core.diff_report import finding_fingerprint, normalize_url
    a = F(url="HTTP://Example.COM:80/item/?b=2&a=1&token=aaa#frag")
    b = F(url="http://example.com/item?a=1&b=2&token=bbb")
    assert finding_fingerprint(a) == finding_fingerprint(b)
    assert normalize_url("https://example.com:443/") == "https://example.com/"
    assert normalize_url("") == ""
    assert normalize_url("/admin/") == "/admin"


def test_diff_input_forms_and_dedup():
    """ScanResult / db findings 列表 / aggregated urls 展开 / 同指纹去重。"""
    from core.diff_report import diff, extract_findings
    from core.result import ScanResult
    result = ScanResult("http://example.com")
    result.add("SQL注入", "HIGH", "参数 id 存在注入",
               url="http://example.com/item?id=1")
    db_rows = [F(), F(severity="LOW")]          # 同指纹两条，保留高等级
    d = diff(db_rows, result)
    assert d["summary"]["old_total"] == 1
    assert d["summary"]["persistent"] == 1
    assert d["persistent"][0]["severity"] == "HIGH"
    assert d["meta"]["new"]["target"] == "http://example.com"

    agg = [{"category": "敏感信息泄露", "severity": "LOW",
             "detail": "备份文件", "confidence": "确认", "evidence": "",
             "urls": ["http://example.com/a.zip", "http://example.com/b.zip"],
             "count": 2}]
    assert len(extract_findings({"aggregated": agg})) == 2
    assert diff([], [])["summary"]["added"] == 0


def test_diff_files_markdown_json_cli(tmp_path, capsys):
    from core.diff_report import (diff_files, main, render_markdown,
                                  to_json, write_diff)
    old_p, new_p = tmp_path / "old.json", tmp_path / "new.json"
    old_p.write_text(json.dumps(report(
        [F(), F(category="XSS", detail="反射 | 型\nXSS",
                url="http://example.com/s")]), ensure_ascii=False),
        encoding="utf-8")
    new_p.write_text(json.dumps(report(
        [F(), F(category="目录遍历", detail="../ 遍历",
                url="http://example.com/d")], score=60,
        scan_time="2026-12-26T10:00:00"), ensure_ascii=False),
        encoding="utf-8")

    d = diff_files(str(old_p), str(new_p))
    assert (d["summary"]["added"], d["summary"]["fixed"],
            d["summary"]["persistent"]) == (1, 1, 1)

    md = render_markdown(d)
    for needle in ("# 扫描对比报告", "## 新增（1）", "## 已修复（1）",
                   "## 持续存在（1）", "目录枚举", "风险评分：50 → 60",
                   "反射 \\| 型 XSS"):        # 表格转义
        assert needle in md, needle
    parsed = json.loads(to_json(d))
    assert parsed["summary"] == d["summary"]

    written = write_diff(d, md_path=str(tmp_path / "d.md"),
                         json_path=str(tmp_path / "d.json"))
    assert json.loads(open(written["json"], encoding="utf-8").read())[
        "summary"]["added"] == 1
    assert "扫描对比报告" in open(written["markdown"], encoding="utf-8").read()

    # CLI：默认 md 到 stdout；--fail-on-added 有新增退出 1；无新增退出 0
    assert main([str(old_p), str(new_p)]) == 0
    assert "新增" in capsys.readouterr().out
    assert main([str(old_p), str(new_p), "--format", "json",
                 "--fail-on-added"]) == 1
    assert main([str(new_p), str(new_p), "--fail-on-added"]) == 0
    capsys.readouterr()
    assert main([str(tmp_path / "nope.json"), str(new_p)]) == 2


# ================================================================ 11 插件市场
PLUGIN = b'''from core.scanner import BaseScanner


class DemoScanner(BaseScanner):
    name = "demo_plugin"
    passive = True

    def run(self):
        pass
'''
PLUGIN_V2 = PLUGIN.replace(b"pass", b"return  # v2")


def _entry(data, version="1.0.0", name="demo_plugin", **kw):
    e = {"name": name, "version": version, "description": "demo 插件",
         "author": "test", "tags": ["demo"], "file": f"{name}.py",
         "sha256": hashlib.sha256(data).hexdigest()}
    e.update(kw)
    return e


def _write_index(tmp_path, entries, files):
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    for fname, data in files.items():
        (src / fname).write_bytes(data)
    index = src / "index.json"
    index.write_text(json.dumps({"plugins": entries}), encoding="utf-8")
    return str(index)


def test_market_compare_versions():
    from core.plugin_market import compare_versions, version_gt
    assert compare_versions("1.0.0-beta", "1.0.0") == -1
    assert compare_versions("1.0.0-alpha", "1.0.0-beta") == -1
    assert compare_versions("1.0.0-rc.2", "1.0.0-rc.1") == 1
    assert compare_versions("v1.2", "1.2.0") == 0
    assert compare_versions("1.2.3+build9", "1.2.3") == 0
    assert compare_versions("2.0", "1.9.9") == 1
    assert version_gt("1.0.0", "1.0.0-beta")
    assert not version_gt("1.0.0-beta", "1.0.0")


def test_market_ast_bypass_rejected():
    from core.plugin_market import validate_plugin_source
    template = (b"from core.scanner import BaseScanner\n"
                b"class S(BaseScanner):\n    name = 'x'\n"
                b"    def run(self):\n        %s\n")
    evil = [
        b"import os; os.system('id')",
        b"import os as o; o.system('id')",
        b"from os import system; system('id')",
        b"from os import system as s; s('id')",
        b"import subprocess; subprocess.run(['id'])",
        b"from subprocess import run; run(['id'])",
        b"eval('1+1')",
        b"f = eval; f('1')",
        b"f = eval; g = f; g('1')",
        b"__import__('os').system('id')",
        b"import importlib; importlib.import_module('os')",
        b"from importlib import import_module; import_module('os')",
        b"import os; getattr(os, 'system')('id')",
        b"import os; getattr(os, 'sys' + 'tem')('id')",
        b"getattr(__builtins__, 'eval')('1')",
        b"x = ().__class__.__subclasses__()",
        b"from socket import socket; socket()",
        b"import socket; socket.create_connection(('1.2.3.4', 80))",
        b"import shutil; shutil.rmtree('/tmp/x')",
        b"import os; os.remove('/tmp/x')",
        b"open('/tmp/x', 'w').write('x')",
        b"compile('1', '<s>', 'eval')",
    ]
    for code in evil:
        assert validate_plugin_source(template % code), code
    legit = [
        b"pass",
        b"import os; print(os.path.join('a', 'b'))",
        b"from os import path; path.exists('x')",
        b"data = open('x.txt').read()",
        b"import re; re.search('a', 'b')",
        b"v = getattr(self, 'name', '')",
    ]
    for code in legit:
        assert validate_plugin_source(template % code) == [], code
    # 仓库示例插件必须仍能通过
    data = open(os.path.join(ROOT, "plugins", "example_plugin.py"),
                "rb").read()
    assert validate_plugin_source(data) == []


def test_market_install_rejects_ast_and_sha(tmp_path):
    """审查不过 / sha256 不符：拒绝安装且不落盘、不记账。"""
    from core import plugin_market as pm
    dest = str(tmp_path / "plugins")
    evil = PLUGIN.replace(b"pass", b"import os as o; o.system('id')")
    index = _write_index(tmp_path, [_entry(evil)],
                         {"demo_plugin.py": evil})
    market = pm.PluginMarket(index, dest)
    with pytest.raises(pm.MarketError, match="静态校验"):
        market.install("demo_plugin")
    assert not (tmp_path / "plugins" / "demo_plugin.py").exists()
    assert market.installed() == []

    index = _write_index(tmp_path, [_entry(PLUGIN_V2)],
                         {"demo_plugin.py": PLUGIN})   # 索引 sha 与文件不符
    market = pm.PluginMarket(index, dest)
    with pytest.raises(pm.MarketError, match="sha256"):
        market.install("demo_plugin")
    assert market.installed() == []


def test_market_pluginmarket_full_loop(tmp_path):
    from core import plugin_market as pm
    dest = str(tmp_path / "plugins")
    other = PLUGIN.replace(b"demo_plugin", b"other_plugin")
    index = _write_index(
        tmp_path,
        [_entry(PLUGIN), _entry(other, name="other_plugin",
                                description="另一个", tags=["misc"])],
        {"demo_plugin.py": PLUGIN, "other_plugin.py": other})
    market = pm.PluginMarket(index, dest)

    assert [r["name"] for r in market.refresh()] == \
        ["demo_plugin", "other_plugin"]
    assert [r["name"] for r in market.search("misc")] == ["other_plugin"]
    assert [r["name"] for r in market.search("DEMO")] == ["demo_plugin"]
    assert market.get("nope") is None
    assert all(r["installed"] is None for r in market.list())

    rec = market.install("demo_plugin")
    assert rec["version"] == "1.0.0" and rec["upgraded_from"] is None
    assert [r["name"] for r in market.installed()] == ["demo_plugin"]
    assert market.verify() == []
    assert market.check_updates() == []
    # 同版重装拒绝；force 可重装；未装插件 update 报错
    with pytest.raises(pm.MarketError):
        market.install("demo_plugin")
    assert market.install("demo_plugin", force=True)["version"] == "1.0.0"
    with pytest.raises(pm.MarketError, match="未安装"):
        market.update("other_plugin")
    assert market.update("demo_plugin")[0]["note"] == "已是最新"

    # 索引发布 v2 -> 单个 update；再发布 other v2 并装旧版 -> update() 全量
    index = _write_index(
        tmp_path,
        [_entry(PLUGIN_V2, version="2.0.0"),
         _entry(other, name="other_plugin", description="另一个",
                tags=["misc"])],
        {"demo_plugin.py": PLUGIN_V2, "other_plugin.py": other})
    market = pm.PluginMarket(index, dest)
    assert [r["name"] for r in market.check_updates()] == ["demo_plugin"]
    assert market.update("demo_plugin") == [
        {"name": "demo_plugin", "ok": True, "from": "1.0.0", "to": "2.0.0"}]
    assert (tmp_path / "plugins" / "demo_plugin.py").read_bytes() == PLUGIN_V2
    assert (tmp_path / "plugins" / "demo_plugin.py.bak").exists()
    # 降级拒绝（索引退回 v1）
    index = _write_index(tmp_path, [_entry(PLUGIN)],
                         {"demo_plugin.py": PLUGIN})
    with pytest.raises(pm.MarketError):
        pm.PluginMarket(index, dest).install("demo_plugin")

    # 篡改已装文件 -> verify 报警；卸载清文件与记账
    (tmp_path / "plugins" / "demo_plugin.py").write_bytes(b"tampered")
    assert market.verify()[0]["name"] == "demo_plugin"
    assert market.uninstall("demo_plugin") is True
    assert market.installed() == []
    assert market.uninstall("demo_plugin") is False


def test_market_remote_index_via_fetcher(tmp_path):
    """http 索引 + http 插件文件：fetcher mock 全程不外联。"""
    from core import plugin_market as pm
    index_doc = json.dumps({"plugins": [
        _entry(PLUGIN, file=None,
               url="https://plugins.example.com/demo_plugin.py")]})
    # _entry 带 file，删掉走 url
    doc = json.loads(index_doc)
    del doc["plugins"][0]["file"]
    pages = {"https://plugins.example.com/index.json":
             json.dumps(doc).encode(),
             "https://plugins.example.com/demo_plugin.py": PLUGIN}
    market = pm.PluginMarket("https://plugins.example.com/index.json",
                             str(tmp_path / "plugins"),
                             fetcher=lambda u: pages[u])
    assert market.search("demo")[0]["latest"] == "1.0.0"
    rec = market.install("demo_plugin")
    assert rec["source"] == "https://plugins.example.com/demo_plugin.py"
    assert market.installed()[0]["sha256"] == \
        hashlib.sha256(PLUGIN).hexdigest()


def test_market_cli_search(tmp_path, capsys):
    from core import plugin_market as pm
    index = _write_index(tmp_path, [_entry(PLUGIN)],
                         {"demo_plugin.py": PLUGIN})
    dest = str(tmp_path / "plugins")
    assert pm.main(["search", "demo", "--index", index, "--dir", dest]) == 0
    assert "demo_plugin" in capsys.readouterr().out
    assert pm.main(["search", "zzz", "--index", index, "--dir", dest]) == 0
    assert "demo_plugin" not in capsys.readouterr().out
    assert pm.main(["install", "demo_plugin", "--index", index,
                    "--dir", dest]) == 0
    assert pm.main(["installed", "--dir", dest]) == 0
    assert "demo_plugin 1.0.0" in capsys.readouterr().out
    assert pm.main(["verify", "--dir", dest]) == 0
    assert pm.main(["uninstall", "demo_plugin", "--dir", dest]) == 0
    capsys.readouterr()
