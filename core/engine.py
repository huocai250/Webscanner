"""
扫描引擎：单目标扫描主循环（被 CLI / 批量 / Web UI / GUI 共用）
Author: 火柴 | GitHub: huocai250

v14 起不再维护 PLAN / DISPLAY 两份手工清单，全部来自 core/registry.py。
"""
import time
from concurrent.futures import ThreadPoolExecutor

from core import registry
from core.chains import build_chains, run_pivots
from core.colors import Colors, log, raw
from core.config import ScanConfig
from core.plugins import load_plugins
from core.result import ScanResult
from core.scanner import ScanContext

# 向后兼容：外部（Web UI / 测试）仍可能引用这几个名字
PLAN = registry.all_scanners()
DISPLAY = registry.DISPLAY
display_name = registry.display_name
PoCScanner = registry.get("poc")   # 兼容旧引用


def total_checks(cfg=None) -> int:
    """统计内置检测规则/签名总量，用于向用户如实展示覆盖面。"""
    return registry.checks_total(cfg)


def build_plan(cfg: ScanConfig):
    """返回本次扫描应运行的模块类列表（含插件，应用 skip/passive）。"""
    names = {getattr(c, "name", c.__name__) for c in PLAN}
    if getattr(cfg, "poc_only", False):
        poc = registry.get("poc")
        plan = [poc] if poc else []
    else:
        plan = list(PLAN)
    if cfg.plugins_dir:
        plan += [c for c in load_plugins(cfg.plugins_dir)
                 if getattr(c, "name", c.__name__) not in names]

    selected = []
    for cls in plan:
        name = getattr(cls, "name", cls.__name__)
        if name in cfg.skip:
            continue
        # --poc-only 为显式意图，优先级高于 --passive 的模块过滤
        if cfg.passive and not getattr(cls, "passive", False) \
                and not getattr(cfg, "poc_only", False):
            continue
        selected.append(cls)
    return selected


def run_scan(cfg: ScanConfig, progress=None, verbose=True) -> ScanResult:
    """对单个目标执行完整扫描并返回结果。"""
    result = ScanResult(cfg.normalized_target())
    # v14: 续跑（--resume）——已知发现先写进去重集，本次不再重复报
    if getattr(cfg, "resume", None):
        try:
            from core import db as _results_db
            _store = _results_db.open_db(cfg.db_path or _results_db.default_path())
            _keys = _store.seen_keys(cfg.resume)
            _store.close()
            with result._lock:
                result._seen |= _keys
            log("INFO", f"续跑基线 {cfg.resume}：已载入 {len(_keys)} 条历史发现用于去重")
        except Exception as _e:                   # noqa: BLE001
            log("WARN", f"续跑基线加载失败: {_e}")
    ctx = ScanContext(cfg, result)
    plan = build_plan(cfg)
    total = len(plan)
    counter = {"i": 0}

    def run_module(cls):
        counter["i"] += 1
        i = counter["i"]
        name = getattr(cls, "name", cls.__name__)
        cn = display_name(name)
        if verbose:
            raw(f"\n{Colors.PURPLE}{'─' * 55}{Colors.RESET}")
            log("INFO", f"▶ 模块 [{i}/{total}]: {Colors.BOLD}{cn}{Colors.RESET}")
        try:
            started = time.time()
            cls(ctx).run()
            cost = time.time() - started
            if verbose:
                log("INFO", f"✔ 完成 [{cn}] 用时 {cost:.1f}s"
                            f" | 累计发现 {len(result.findings)}")
        except KeyboardInterrupt:
            log("WARN", "用户中断，生成当前报告...")
            raise
        except Exception as e:                    # noqa: BLE001
            log("WARN", f"模块 [{cn}] 异常: {e}")
        if progress:
            try:
                progress(cn, i, total, len(result.findings))
            except Exception:                     # noqa: BLE001
                pass

    try:
        if getattr(cfg, "parallel", False) and len(plan) > 2:
            run_module(plan[0])
            rest = plan[1:]
            passive = [c for c in rest if getattr(c, "passive", False)]
            active = [c for c in rest if not getattr(c, "passive", False)]
            if passive:
                log("INFO", f"并行执行 {len(passive)} 个被动模块"
                            f"（{min(6, cfg.threads)} 线程）")
                with ThreadPoolExecutor(max_workers=max(1, min(6, cfg.threads))) as ex:
                    list(ex.map(run_module, passive))
            for cls in active:
                run_module(cls)
        else:
            for cls in plan:
                run_module(cls)
    except KeyboardInterrupt:
        pass

    # 攻击链：先按发现补跑后续模块，再汇总成链
    if getattr(cfg, "chains", True):
        try:
            run_pivots(ctx, result)
            for chain in build_chains(result):
                result.add_chain(chain["name"], chain["severity"], chain["steps"],
                                 chain["evidence"], chain.get("findings", 0))
            if result.chains:
                log("INFO", f"攻击链: {len(result.chains)} 条 → "
                            + "；".join(c["name"] for c in result.chains))
        except Exception as e:                    # noqa: BLE001
            log("WARN", f"攻击链组装失败: {e}")

    result.store = ctx.store
    if ctx.store:
        log("INFO", f"战利品汇总: {ctx.store.summary_line()}")

    result.finish()
    return result
