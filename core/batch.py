"""
批量 / 异步多目标扫描
Author: 火柴 | GitHub: huocai250

用 asyncio 并发调度多个目标的扫描（每个目标的扫描内部仍是线程池引擎，
通过 run_in_executor 包装，实现「多目标并发、互不阻塞」）。
不依赖 aiohttp，仅用标准库。

隔离原则：单个目标抛异常只标记该目标失败（result.error），不拖垮
整批；重复目标（归一化后相同）只扫一次，不互相覆盖结果。
"""
import copy
import asyncio
from concurrent.futures import ThreadPoolExecutor

from core.config import ScanConfig, normalize_url, validate_concurrency
from core.engine import run_scan
from core.result import ScanResult
from core.colors import log, Colors


def dedupe_targets(targets: list) -> list:
    """按归一化 URL 去重（example.com 与 HTTP://EXAMPLE.COM/ 算同一个），
    保留首次出现的原始写法与顺序。"""
    seen = set()
    out = []
    for target in targets or []:
        t = str(target).strip()
        if not t:
            continue
        key = normalize_url(t).rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        out.append(t)
    return out


def load_targets(path: str) -> list:
    with open(path, encoding="utf-8", errors="ignore") as f:
        lines = [ln.strip() for ln in f
                 if ln.strip() and not ln.strip().startswith("#")]
    return dedupe_targets(lines)


def _cfg_for(base_cfg: ScanConfig, target: str) -> ScanConfig:
    # 深拷贝：浅拷贝会让各目标共享同一个 skip 集合/headers 字典，
    # 任一目标扫描期间修改配置都会串到其它目标。
    cfg = copy.deepcopy(base_cfg)
    cfg.target = target
    # 作用域默认锁定各自目标主机（空 scope 的语义即「只扫本目标」）
    if not base_cfg.scope:
        cfg.scope = []
    return cfg


async def _run_all(base_cfg: ScanConfig, targets: list, concurrency: int) -> dict:
    concurrency = validate_concurrency(concurrency)
    targets = dedupe_targets(targets)
    results = {}
    sem = asyncio.Semaphore(concurrency)
    loop = asyncio.get_running_loop()
    executor = ThreadPoolExecutor(max_workers=concurrency)

    async def worker(target):
        async with sem:
            cfg = _cfg_for(base_cfg, target)
            log("INFO", f"{Colors.CYAN}[批量] 开始: {target}{Colors.RESET}")
            try:
                # 并发多目标时关闭逐模块的花哨输出，避免交错
                res = await loop.run_in_executor(
                    executor, lambda: run_scan(cfg, verbose=False))
            except Exception as exc:            # noqa: BLE001 - 单目标隔离
                # 此前 gather 无 return_exceptions 且 worker 不捕获：
                # 一个目标炸掉，整批结果全丢。现只标记该目标失败。
                log("ERROR", f"[批量] 失败: {target}（{type(exc).__name__}: {exc}）")
                res = ScanResult(cfg.normalized_target(),
                                 min_severity=getattr(cfg, "min_severity", "low"))
                res.error = f"{type(exc).__name__}: {exc}"
                results[target] = res
                return
            results[target] = res
            log("INFO", f"{Colors.GREEN}[批量] 完成: {target} "
                        f"（{len(res.findings)} 项, 风险 {res.risk_score()}）{Colors.RESET}")

    try:
        outcomes = await asyncio.gather(
            *(worker(t) for t in targets), return_exceptions=True)
        for target, outcome in zip(targets, outcomes):
            if isinstance(outcome, BaseException) and target not in results:
                # worker 内部已捕获普通异常；这里兜底取消等意外，
                # 保证每个目标在结果里都有交代，而不是整批抛出。
                log("ERROR", f"[批量] 失败: {target}（{outcome!r}）")
                res = ScanResult(normalize_url(target))
                res.error = repr(outcome)
                results[target] = res
    finally:
        executor.shutdown(wait=True)
    return results


def run_batch(base_cfg: ScanConfig, targets: list, concurrency: int = 3) -> dict:
    """并发扫描多个目标，返回 {target: ScanResult}（失败目标带 .error）。

    concurrency 越界（负数/极大）直接抛 ConfigError，不静默钳制：
    此前 max(1, concurrency) 让 -5 变 1、100000 真开十万线程池。
    """
    concurrency = validate_concurrency(concurrency)
    targets = dedupe_targets(targets)
    log("INFO", f"批量扫描 {len(targets)} 个目标（并发 {concurrency}）...")
    return asyncio.run(_run_all(base_cfg, targets, concurrency))
