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
    from core.config import validate_config, validate_skip_names
    validate_config(cfg)
    names = {getattr(c, "name", c.__name__) for c in PLAN}
    # --skip 写错名在此报错（含插件名），不再静默失效照样跑
    known = set(names)
    if cfg.plugins_dir:
        known |= {getattr(c, "name", c.__name__)
                  for c in load_plugins(cfg.plugins_dir)}
    validate_skip_names(getattr(cfg, "skip", set()), known)
    if getattr(cfg, "poc_only", False):
        poc = registry.get("poc")
        plan = [poc] if poc else []
    else:
        plan = list(PLAN)
    if cfg.plugins_dir:
        plan += [c for c in load_plugins(cfg.plugins_dir)
                 if getattr(c, "name", c.__name__) not in names]

    # v14.2：只关心中高危——天生低危的模块直接不跑，把请求预算留给注入类
    floor = getattr(cfg, "min_severity", "medium")
    low_value = set(registry.modules_below(floor)) if floor != "low" else set()
    selected = []
    for cls in plan:
        name = getattr(cls, "name", cls.__name__)
        if name in cfg.skip:
            continue
        if name in low_value and not getattr(cfg, "poc_only", False):
            continue
        # 真被动：--passive 优先于 --poc-only，PoC 模板批量发包
        # 不得借 poc-only 绕过被动过滤
        if cfg.passive and not getattr(cls, "passive", False):
            continue
        selected.append(cls)
    if low_value:
        skipped = [registry.display_name(n) for n in low_value]
        log("INFO", f"按 --min-severity {floor} 跳过 {len(skipped)} 个低价值模块："
                    f"{'、'.join(skipped)}")
    return selected


def _parallel_workers(cfg: ScanConfig) -> int:
    """模块级并发数：显式配置优先，否则 6，且不超过线程数的 2 倍。"""
    try:
        want = int(getattr(cfg, "parallel_workers", 6) or 6)
    except (TypeError, ValueError):
        want = 6
    return max(1, min(want, max(2, int(cfg.threads or 10))))


def run_scan(cfg: ScanConfig, progress=None, verbose=True) -> ScanResult:
    """对单个目标执行完整扫描并返回结果。"""
    result = ScanResult(cfg.normalized_target(),
                        min_severity=getattr(cfg, "min_severity", "medium"))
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
            # 顺序前提：Crawler 发现的注入点是后序注入类模块的输入，
            # Fingerprint 的指纹决定 PoC 模板是否参与匹配。
            # 这两步之外，全部模块进同一个池子里跑（v14.1 起不再只并行被动模块）。
            workers = _parallel_workers(cfg)
            head = [plan[0]]
            rest = plan[1:]
            fp = [c for c in rest if getattr(c, "name", "") == "fingerprint"]
            rest = [c for c in rest if c not in fp]
            for cls in head + fp:
                run_module(cls)
            if rest:
                log("INFO", f"并行执行 {len(rest)} 个模块（{workers} 并发，"
                            f"单模块内部仍按 --threads 并发）")
                with ThreadPoolExecutor(max_workers=workers) as ex:
                    list(ex.map(run_module, rest))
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

    ctx.close()                     # 释放共享连接池
    result.finish()
    return result
