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


# ---- 23 项整合：断点续扫 / Burp 导入 / 误报套用（默认关闭） -------------
def _checkpoint_open(cfg, plan):
    """启用 --checkpoint-db 时打开任务状态库并裁剪已完成模块。

    返回 (store, scan_id, plan)：未启用返回 (None, None, plan)。
    续扫时恢复已存发现与爬虫状态（注入点/已发现 URL/指纹），
    否则跳过 crawler 后后序注入类模块会失去输入。
    """
    if not getattr(cfg, "checkpoint_db", None):
        return None, None, plan
    from core.resume import ResumeStore
    store = ResumeStore(cfg.checkpoint_db)
    names = [getattr(c, "name", c.__name__) for c in plan]
    scan_id = store.create_scan(
        cfg.normalized_target(), tasks=names,
        resume_id=getattr(cfg, "checkpoint_id", None) or None)
    cfg.checkpoint_id = scan_id          # 回写供 CLI 打印续扫提示
    remaining = set(store.remaining(scan_id, names))
    skipped = [n for n in names if n not in remaining]
    if skipped:
        log("INFO", f"断点续扫 {scan_id}：跳过已完成 {len(skipped)} 个模块"
                    f"（{', '.join(skipped[:8])}）")
    else:
        log("INFO", f"断点续扫已启用：checkpoint_id={scan_id}"
                    f"（中断后 --checkpoint-db {cfg.checkpoint_db} "
                    f"--checkpoint-id {scan_id} 续扫）")
    return store, scan_id, [c for c in plan
                            if getattr(c, "name", c.__name__) in remaining]


def _checkpoint_restore(store, scan_id, ctx, result):
    """把检查点里已存的发现/爬虫状态恢复进本次结果与上下文。"""
    restored = 0
    for d in store.findings(scan_id):
        if not isinstance(d, dict) or not d.get("category"):
            continue
        http = d.get("http") or {}
        if result.add(d["category"], d.get("severity", "INFO"),
                      d.get("detail", ""), evidence=d.get("evidence", ""),
                      url=d.get("url", ""),
                      confidence=d.get("confidence") or None,
                      http_request=http.get("request", ""),
                      http_response=http.get("response", "")):
            restored += 1
    state = store.load_state(scan_id, "ctx", {}) or {}
    for ip in state.get("injection_points", []) or []:
        if isinstance(ip, dict) and ip.get("url"):
            ctx.add_injection_point(ip["url"], ip.get("method", "GET"),
                                    ip.get("params") or {},
                                    ip.get("source", "checkpoint"))
    for url in state.get("discovered_urls", []) or []:
        ctx.add_discovered_url(url)
    for fp in state.get("fingerprints", []) or []:
        if isinstance(fp, dict) and fp.get("name"):
            ctx.add_fingerprint(fp["name"], fp.get("category", ""),
                                fp.get("version", ""))
    if restored or state:
        log("INFO", f"检查点恢复：发现 {restored} 条 / "
                    f"注入点 {len(ctx.injection_points)} 个")


def _checkpoint_save(store, scan_id, ctx, result):
    """每模块后落盘发现与爬虫状态（指纹去重，中断不丢）。"""
    if store is None:
        return
    try:
        for finding in list(result.findings):
            store.record_finding(scan_id, finding)
        store.save_state(scan_id, "ctx", {
            "injection_points": list(ctx.injection_points),
            "discovered_urls": list(ctx.discovered_urls),
            "fingerprints": list(ctx.fingerprints),
        })
    except Exception as e:                       # noqa: BLE001 存档不拖垮扫描
        log("WARN", f"检查点保存失败: {e}")


def _burp_seed(cfg, ctx):
    """--burp-import：流量种子 URL 登记为已发现/注入点（仅作用域内）。"""
    if not getattr(cfg, "burp_import", None):
        return
    try:
        from utils.burp import burp_seed_urls, import_burp_traffic
        from utils.http import strip_query, url_params
        seeds = burp_seed_urls(import_burp_traffic(cfg.burp_import))
    except Exception as e:                       # noqa: BLE001
        log("WARN", f"Burp 导入失败（流量种子跳过）: {e}")
        return
    added = 0
    for url in seeds:
        if not cfg.in_scope(url):
            continue
        ctx.add_discovered_url(url)
        params = url_params(url)
        if params:
            ctx.add_injection_point(strip_query(url), "GET", params, "burp")
        added += 1
    if seeds:
        log("INFO", f"Burp 流量导入：{len(seeds)} 条种子，"
                    f"作用域内登记 {added} 条")


def _burp_merge_issues(cfg, result):
    """--burp-import：Burp Scanner 问题并入本次结果。"""
    if not getattr(cfg, "burp_import", None):
        return
    try:
        from utils.burp import import_issues_into_result
        added = import_issues_into_result(result, cfg.burp_import)
        if added:
            log("INFO", f"Burp 问题并入：新增 {added} 条发现")
    except Exception as e:                       # noqa: BLE001
        log("WARN", f"Burp 问题导入失败: {e}")


def _apply_false_positives(cfg, result):
    """套用误报规则（同类降级 / 精确抑制）。

    默认套用：fp_db 未显式指定时用 default_path()（存在才套，
    不存在静默跳过）；--no-fp / cfg.no_fp 关闭；显式 --fp-db
    指向不存在的库仍警告（多半是路径写错，不能静默）。
    """
    if getattr(cfg, "no_fp", False):
        return
    import os
    fp_db = getattr(cfg, "fp_db", None)
    if not fp_db:
        from core.false_positive import default_path
        fp_db = default_path()
        if not os.path.exists(fp_db):
            return
    elif not os.path.exists(fp_db):
        log("WARN", f"误报规则库不存在，跳过套用: {fp_db}")
        return
    try:
        from core.false_positive import FalsePositiveStore
        store = FalsePositiveStore(fp_db)
        try:
            outcome = store.apply_to_result(result)
        finally:
            store.close()
        if outcome["suppressed"] or outcome["downgraded"]:
            log("INFO", f"误报规则套用：抑制 {outcome['suppressed']} 条，"
                        f"同类降级 {outcome['downgraded']} 条")
    except Exception as e:                       # noqa: BLE001
        log("WARN", f"误报规则套用失败: {e}")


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
    ck_store, ck_id, plan = _checkpoint_open(cfg, plan)
    if ck_store is not None:
        _checkpoint_restore(ck_store, ck_id, ctx, result)
    _burp_seed(cfg, ctx)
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
            _mod = cls(ctx)
            _mt = float(getattr(cfg, "module_timeout", 0) or 0)
            if _mt > 0:
                from core.scanner import run_with_deadline
                _done, _ = run_with_deadline(_mod.run, _mt, name=name, ctx=ctx)
                if not _done:
                    log("WARN", f"模块 [{cn}] 软超时 {_mt}s 已放弃等待，覆盖不完整")
            else:
                _mod.run()
            cost = time.time() - started
            if verbose:
                log("INFO", f"✔ 完成 [{cn}] 用时 {cost:.1f}s"
                            f" | 累计发现 {len(result.findings)}")
            if ck_store is not None:
                ck_store.mark_done(ck_id, name,
                                   result={"findings": len(result.findings)})
        except KeyboardInterrupt:
            log("WARN", "用户中断，生成当前报告...")
            raise
        except Exception as e:                    # noqa: BLE001
            log("WARN", f"模块 [{cn}] 异常: {e}")
            if ck_store is not None:
                ck_store.mark_failed(ck_id, name, e)
        finally:
            _checkpoint_save(ck_store, ck_id, ctx, result)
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
        interrupted = True
    else:
        interrupted = False

    # Burp issues 先并入，再套误报规则，最后才组装攻击链：
    # 链（run_pivots/build_chains）只吃误报过滤后保留的发现，
    # 被抑制/降级的发现不再触发 pivot 或拼进链里。
    _burp_merge_issues(cfg, result)
    _apply_false_positives(cfg, result)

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

    _checkpoint_save(ck_store, ck_id, ctx, result)
    if ck_store is not None:
        try:
            if interrupted:
                ck_store.interrupt_scan(ck_id)
                log("INFO", f"检查点已保存（interrupted）：--checkpoint-db "
                            f"{cfg.checkpoint_db} --checkpoint-id {ck_id} 续扫")
            else:
                ck_store.finish_scan(ck_id)
        finally:
            ck_store.close()

    result.store = ctx.store
    if ctx.store:
        log("INFO", f"战利品汇总: {ctx.store.summary_line()}")

    ctx.close()                     # 释放共享连接池
    result.finish()
    return result
