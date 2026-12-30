"""子域名自动递归扫描（--recursive-subdomains）。

主目标扫描完成后，把子域名模块发现的存活子域逐个作为新目标，
用同一套配置跑完整扫描流程（全部模块 + PoC + 现有利用模块），
子域的子域按 --recursive-depth 继续 BFS 展开。

护栏：
- 默认关闭，显式 --recursive-subdomains 才开启（扩大扫描范围须用户点头）；
- passive 模式不递归（被动模式不主动扩面，子域名模块本身也不跑）；
- 去重防循环：同一主机只扫一次（含主目标本身）；
- 深度上限（默认 1 层）+ 子目标总数上限（默认 50），防爆；
- 子目标配置深拷贝主配置：--no-exploit / --redact / 代理 / 限速等
  全部继承；作用域默认锁定子目标自身主机；
- 显式 --scope 时，子域不在 scope 后缀内则跳过（不越用户划的界）；
- 子目标不复用 checkpoint/resume/diff/burp 导入，避免状态串扰；
- 显式指定的 redis/mysql 服务目标不带到子目标（改为探测子目标自身）。
"""
import copy
import ssl
import urllib.error
import urllib.request
from collections import deque
from urllib.parse import urlparse

from core.colors import log
from core.config import normalize_url
from core.result import ScanResult


def _host_of(target: str) -> str:
    return (urlparse(normalize_url(target)).hostname or "").lower().rstrip(".")


def _explicit_port(target: str):
    try:
        return urlparse(normalize_url(target)).port
    except ValueError:
        return None


def extract_subdomains(result, base_host: str = "") -> list:
    """从扫描结果取存活子域主机名（去重、排序、剔除主目标自身）。"""
    hosts = []
    for h in getattr(result, "discovered_subdomains", None) or []:
        h = str(h).strip().lower().rstrip(".")
        if h and h not in hosts:
            hosts.append(h)
    if not hosts:
        # 兜底：旧结果/外部构造的结果没有登记字段时，从子域名发现里解析
        import re
        for f in getattr(result, "findings", []) or []:
            if not str(getattr(f, "tag", "") or "").startswith("subdomain:"):
                continue
            for h in re.findall(r"([a-z0-9][a-z0-9.-]*\.[a-z]{2,})\(",
                                getattr(f, "detail", "") or ""):
                h = h.lower().rstrip(".")
                if h not in hosts:
                    hosts.append(h)
    base = (base_host or "").lower().rstrip(".")
    return sorted(h for h in hosts if h and h != base)


def _in_user_scope(cfg, host: str) -> bool:
    """显式 --scope 时子域须落在 scope 后缀内；未设 scope 视为放行
    （--recursive-subdomains 本身即用户对子域扩面的明确授权）。"""
    scope = getattr(cfg, "scope", None) or []
    if not scope:
        return True
    for entry in scope:
        suffix = str(entry).strip().lower().lstrip("*.").split(":")[0].rstrip(".")
        if suffix and (host == suffix or host.endswith("." + suffix)):
            return True
    return False


def probe_scheme(host: str, cfg, parent_target: str = ""):
    """探子域 HTTP(S) 存活并选协议；都无响应返回 None。

    优先父目标协议；父目标带显式端口时子目标沿用同一端口
    （本地靶场/非标端口部署）。走代理时不直连探测，默认 https。
    """
    port = _explicit_port(parent_target) if parent_target else None
    parent_scheme = (urlparse(normalize_url(parent_target)).scheme
                     if parent_target else "https")
    schemes = [parent_scheme] + [s for s in ("https", "http")
                                  if s != parent_scheme]
    if getattr(cfg, "proxy", None) or getattr(cfg, "proxy_pool", None) \
            or getattr(cfg, "proxy_file", None):
        return schemes[0], port
    timeout = min(float(getattr(cfg, "timeout", 10) or 10), 5.0)
    ctx = ssl._create_unverified_context()
    for scheme in schemes:
        netloc = f"{host}:{port}" if port else host
        req = urllib.request.Request(
            f"{scheme}://{netloc}/",
            headers={"User-Agent": getattr(cfg, "user_agent", "webscanner")},
            method="GET")
        # 不吃环境变量代理：cfg.proxy 已在上面单独处理，
        # 环境代理会把内网/靶场子域误判为无响应
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ctx))
        try:
            with opener.open(req, timeout=timeout) as resp:
                resp.read(64)
            return scheme, port
        except urllib.error.HTTPError:
            return scheme, port          # 有 HTTP 响应即存活
        except Exception:                # noqa: BLE001 - 探活失败换协议
            continue
    return None


def _child_cfg(base_cfg, target: str):
    cfg = copy.deepcopy(base_cfg)
    cfg.target = target
    cfg.scope = []                       # 锁定子目标自身主机
    # 状态类参数不带到子目标，避免检查点/续跑/对比串扰
    cfg.checkpoint_id = None
    cfg.resume = None
    cfg.diff_scan = None
    cfg.burp_import = None
    # 显式服务目标指向主目标主机，子目标改为探测自身
    cfg.redis_target = []
    cfg.mysql_target = None
    return cfg


def run_recursive(cfg, scan_fn=None, probe_fn=None, verbose=True,
                  root_result=None):
    """扫描主目标并递归扫描存活子域。

    返回 (主目标结果, {子目标URL: 结果})。未开启递归或 passive 时
    只扫主目标，子结果为空 dict。
    """
    if scan_fn is None:
        from core.engine import run_scan
        scan_fn = lambda c: run_scan(c, verbose=verbose)  # noqa: E731
    if probe_fn is None:
        probe_fn = probe_scheme

    root_target = cfg.normalized_target()
    if root_result is None:
        root_result = scan_fn(cfg)
    children = {}

    if not getattr(cfg, "recursive_subdomains", False):
        return root_result, children
    if getattr(cfg, "passive", False):
        log("SKIP", "被动模式：不递归扫描子域名")
        return root_result, children

    max_depth = max(1, int(getattr(cfg, "recursive_depth", 1) or 1))
    max_targets = max(1, int(getattr(cfg, "recursive_max_targets", 50) or 50))
    visited = {_host_of(root_target)}
    queue = deque()
    for host in extract_subdomains(root_result, _host_of(root_target)):
        queue.append((host, 1, root_target))

    scanned = skipped_dead = skipped_scope = 0
    while queue and scanned < max_targets:
        host, depth, parent = queue.popleft()
        if host in visited:
            continue
        visited.add(host)
        if not _in_user_scope(cfg, host):
            skipped_scope += 1
            log("SKIP", f"[递归] {host} 不在 --scope 范围内，跳过")
            continue
        probed = probe_fn(host, cfg, parent)
        if not probed:
            skipped_dead += 1
            log("SKIP", f"[递归] {host} DNS 存活但 HTTP(S) 无响应，跳过")
            continue
        scheme, port = probed
        target = f"{scheme}://{host}:{port}/" if port else f"{scheme}://{host}/"
        scanned += 1
        log("INFO", f"[递归 {scanned}/{max_targets}] 第 {depth} 层子域 "
                    f"{target} 全流程扫描...")
        child_cfg = _child_cfg(cfg, target)
        try:
            result = scan_fn(child_cfg)
        except Exception as exc:         # noqa: BLE001 - 单子域隔离
            log("ERROR", f"[递归] {target} 扫描失败: {type(exc).__name__}: {exc}")
            result = ScanResult(target,
                                min_severity=getattr(cfg, "min_severity", "low"))
            result.error = f"{type(exc).__name__}: {exc}"
        children[target] = result
        if depth < max_depth:
            for sub in extract_subdomains(result, host):
                if sub not in visited:
                    queue.append((sub, depth + 1, target))

    leftover = len([1 for h, _, _ in queue if h not in visited])
    log("INFO", f"[递归] 完成：子域扫描 {scanned} 个"
                + (f"，HTTP 无响应跳过 {skipped_dead} 个" if skipped_dead else "")
                + (f"，scope 外跳过 {skipped_scope} 个" if skipped_scope else "")
                + (f"，达上限未扫 {leftover} 个（--recursive-max 可调）"
                   if leftover else ""))
    return root_result, children
