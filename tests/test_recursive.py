"""子域名自动递归扫描（--recursive-subdomains）单元测试（全 mock）。"""
import sys

from core.config import ScanConfig
from core.recursive import extract_subdomains, run_recursive
from core.result import ScanResult


def _cfg(**kw):
    cfg = ScanConfig(target="https://example.com")
    cfg.recursive_subdomains = True
    for k, v in kw.items():
        setattr(cfg, k, v)
    return cfg


def _scan_factory(tree, seen_cfgs=None):
    """tree: host -> [子域...]，模拟每目标扫描登记其存活子域。"""
    def scan(cfg):
        if seen_cfgs is not None:
            seen_cfgs.append(cfg)
        host = cfg.host()
        res = ScanResult(cfg.normalized_target())
        res.discovered_subdomains = list(tree.get(host, []))
        return res
    return scan


def _probe(host, cfg, parent):
    return ("https", None)


def test_recursive_scans_live_subdomains():
    tree = {"example.com": ["api.example.com", "www.example.com",
                            "example.com"]}
    root, children = run_recursive(_cfg(), scan_fn=_scan_factory(tree),
                                   probe_fn=_probe)
    assert sorted(children) == ["https://api.example.com/",
                                "https://www.example.com/"]


def test_recursive_depth_and_cycle_dedupe():
    tree = {"example.com": ["a.example.com"],
            "a.example.com": ["b.example.com", "example.com",
                              "a.example.com"],
            "b.example.com": ["a.example.com", "c.example.com"]}
    _root, children = run_recursive(
        _cfg(recursive_depth=2), scan_fn=_scan_factory(tree),
        probe_fn=_probe)
    # 第1层 a，第2层 b；c 是第3层不扫；回指主域/自身去重
    assert sorted(children) == ["https://a.example.com/",
                                "https://b.example.com/"]


def test_recursive_max_targets_cap():
    tree = {"example.com": [f"s{i}.example.com" for i in range(10)]}
    _root, children = run_recursive(
        _cfg(recursive_max_targets=3), scan_fn=_scan_factory(tree),
        probe_fn=_probe)
    assert len(children) == 3


def test_recursive_passive_never_recurses():
    tree = {"example.com": ["api.example.com"]}
    _root, children = run_recursive(
        _cfg(passive=True), scan_fn=_scan_factory(tree), probe_fn=_probe)
    assert children == {}


def test_recursive_disabled_by_default():
    cfg = ScanConfig(target="https://example.com")
    tree = {"example.com": ["api.example.com"]}
    _root, children = run_recursive(cfg, scan_fn=_scan_factory(tree),
                                   probe_fn=_probe)
    assert children == {}


def test_recursive_dead_http_skipped():
    tree = {"example.com": ["dead.example.com", "api.example.com"]}
    probe = lambda h, c, p: None if h.startswith("dead") else ("https", None)
    _root, children = run_recursive(_cfg(), scan_fn=_scan_factory(tree),
                                   probe_fn=probe)
    assert list(children) == ["https://api.example.com/"]


def test_recursive_scope_restricts():
    tree = {"example.com": ["api.example.com", "api.other.com"]}
    _root, children = run_recursive(
        _cfg(scope=["example.com"]), scan_fn=_scan_factory(tree),
        probe_fn=_probe)
    assert list(children) == ["https://api.example.com/"]


def test_recursive_child_inherits_no_exploit_and_redact():
    seen = []
    tree = {"example.com": ["api.example.com"]}
    cfg = _cfg(exploit=False, redact=True, checkpoint_id="x",
               redis_target=["example.com:6379"],
               mysql_target="example.com:3306")
    run_recursive(cfg, scan_fn=_scan_factory(tree, seen), probe_fn=_probe)
    child = seen[-1]
    assert child.host() == "api.example.com"
    assert child.exploit is False and child.redact is True
    assert child.scope == []                 # 锁定子目标自身
    assert child.checkpoint_id is None       # 状态不串扰
    assert child.redis_target == [] and child.mysql_target is None


def test_recursive_child_failure_isolated():
    tree = {"example.com": ["bad.example.com", "api.example.com"]}

    def scan(cfg):
        if cfg.host() == "bad.example.com":
            raise RuntimeError("boom")
        res = ScanResult(cfg.normalized_target())
        res.discovered_subdomains = list(tree.get(cfg.host(), []))
        return res

    _root, children = run_recursive(_cfg(), scan_fn=scan, probe_fn=_probe)
    assert children["https://bad.example.com/"].error
    assert children["https://api.example.com/"].error is None


def test_extract_subdomains_fallback_from_finding():
    res = ScanResult("https://example.com")
    res.add("信息泄露", "INFO",
            "发现 2 个存活子域名: api.example.com(1.2.3.4), "
            "www.example.com(1.2.3.5)",
            url="example.com", tag="subdomain:example.com")
    assert extract_subdomains(res, "example.com") == [
        "api.example.com", "www.example.com"]


def test_cli_recursive_flags(monkeypatch=None):
    from core.cli_args import parse_args
    old = sys.argv
    sys.argv = ["webscanner", "https://example.com",
                "--recursive-subdomains", "--recursive-depth", "2",
                "--recursive-max", "9"]
    try:
        args = parse_args()
    finally:
        sys.argv = old
    assert args.recursive_subdomains is True
    assert args.recursive_depth == 2 and args.recursive_max == 9
