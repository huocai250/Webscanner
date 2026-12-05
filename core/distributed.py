"""
分布式扫描（v14，可选依赖 redis）

一台机器扫 500 个域名会被带宽与并发拖死。这里给一个最小可用的队列：

  # 调度端：把目标丢进队列
  python main.py --enqueue targets.txt --broker redis://127.0.0.1:6379/0 --threads 20

  # 执行端（可起 N 个，跨机器）
  python main.py --worker --broker redis://127.0.0.1:6379/0

队列只存目标与少量配置覆盖，结果写回 `wvs:results`（JSON 行）与 SQLite（--db）。
没有 redis 依赖时明确报错，不做假实现。
Author: 火柴 | GitHub: huocai250
"""
import json
import time
import uuid

QUEUE = "wvs:targets"
RESULTS = "wvs:results"


def _client(broker: str):
    try:
        import redis
    except Exception as exc:                    # noqa: BLE001
        raise RuntimeError(
            "分布式模式需要 redis 客户端：pip install redis") from exc
    return redis.Redis.from_url(broker, decode_responses=True)


def enqueue(broker: str, targets, threads: int = 10, extra: dict = None) -> int:
    """把目标逐条推入队列，返回入队条数。"""
    r = _client(broker)
    n = 0
    for target in targets:
        target = (target or "").strip()
        if not target or target.startswith("#"):
            continue
        job = {"id": uuid.uuid4().hex[:12], "target": target,
               "threads": threads, "extra": extra or {}, "ts": time.time()}
        r.lpush(QUEUE, json.dumps(job, ensure_ascii=False))
        n += 1
    return n


def queue_len(broker: str) -> int:
    return int(_client(broker).llen(QUEUE))


def drain(broker: str, limit: int = 0):
    r = _client(broker)
    out = []
    while True:
        if limit and len(out) >= limit:
            break
        raw = r.rpop(QUEUE)
        if raw is None:
            break
        out.append(json.loads(raw))
    return out


def publish_result(broker: str, summary: dict):
    r = _client(broker)
    r.lpush(RESULTS, json.dumps(summary, ensure_ascii=False))


def worker(broker: str, timeout: int = 5, once: bool = False):
    """阻塞消费队列并逐目标扫描；Ctrl-C 退出。"""
    from core.colors import log, raw
    from core.config import ScanConfig
    from core.engine import run_scan

    r = _client(broker)
    log("INFO", f"worker 已连接 {broker}，等待任务（Ctrl-C 退出）")
    while True:
        raw_job = r.brpop(QUEUE, timeout=timeout)
        if raw_job is None:
            if once:
                return
            continue
        _, payload = raw_job
        try:
            job = json.loads(payload)
        except Exception:                        # noqa: BLE001
            log("WARN", f"坏任务丢弃: {payload[:80]}")
            continue
        cfg = ScanConfig(target=job["target"])
        cfg.threads = int(job.get("threads", 10))
        for k, v in (job.get("extra") or {}).items():
            if hasattr(cfg, k):
                setattr(cfg, k, v)
        log("INFO", f"开始任务 {job['id']}: {cfg.normalized_target()}")
        try:
            result = run_scan(cfg, verbose=True)
            summary = {
                "job": job["id"], "target": result.target,
                "score": result.risk_score(), "grade": result.risk_grade(),
                "findings": len(result.findings),
                "severity": result.summary(),
                "ts": time.time(),
            }
            publish_result(broker, summary)
            raw(f"[job {job['id']}] {summary['grade']} {summary['score']}/100 "
                f"发现 {summary['findings']}")
        except KeyboardInterrupt:
            return
        except Exception as exc:                 # noqa: BLE001
            log("WARN", f"任务 {job['id']} 失败: {exc}")
        if once:
            return
