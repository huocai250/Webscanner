"""
Web UI 任务队列（E21）：排队 / 限并发 / 看进度 / 取消排队任务。

此前 webui/app.py 每来一个 /scan 就新开一个线程立刻跑，
连点几次就并发打爆目标与本机。现在改为：
  - submit() 只入队（FIFO），固定数量 worker 线程消费，
    同时运行的扫描不超过 max_concurrent；
  - 队列满（max_queue）抛 QueueFull，调用方回 429，不无限堆积；
  - 每个任务有状态机 queued -> running -> done/error，
    排队中可 cancel（running 不强杀，诚实返回 False）；
  - progress 回调把 {done,total,module,findings} 写进任务，
    snapshot()/get() 给 /queue、/status 接口看排队位置与进度。

本模块只用标准库、不依赖 Flask，方便单测；runner(job, report)
由 app.py 注入，report(event_dict) 同时更新任务进度并转发 SSE。
Author: 火柴 | GitHub: huocai250
"""
import queue
import threading
import time
import uuid


class QueueFull(Exception):
    """排队任务数已达上限。"""


class Job:
    def __init__(self, payload, job_id=None):
        self.id = job_id or uuid.uuid4().hex[:12]
        self.payload = payload or {}
        self.status = "queued"          # queued/running/done/error/cancelled
        self.progress = {"done": 0, "total": 0, "module": "", "findings": 0}
        self.error = ""
        self.queued_at = time.time()
        self.started_at = None
        self.finished_at = None

    def percent(self) -> int:
        total = self.progress.get("total") or 0
        if self.status == "done":
            return 100
        if not total:
            return 0
        return min(100, int(100 * (self.progress.get("done") or 0) / total))

    def snapshot(self, position=None, now=None) -> dict:
        now = time.time() if now is None else now
        # 可视化用耗时：排队等待（queued 时持续增长，开始后定格）、
        # 运行耗时（running 时持续增长，结束后定格）。旧字段不变。
        wait_end = self.started_at or self.finished_at or now
        run = None
        if self.started_at is not None:
            run = round(max(0.0, (self.finished_at or now)
                            - self.started_at), 1)
        return {
            "id": self.id, "status": self.status,
            "target": self.payload.get("target", ""),
            "position": position,       # 排队序号（1 起）；非排队为 None
            "ahead": (position - 1) if (self.status == "queued"
                                        and position) else 0,
            "progress": dict(self.progress), "percent": self.percent(),
            "error": self.error,
            "queued_at": self.queued_at, "started_at": self.started_at,
            "finished_at": self.finished_at,
            "wait_seconds": round(max(0.0, wait_end - self.queued_at), 1),
            "run_seconds": run,
        }


class ScanQueue:
    """FIFO 扫描队列：max_concurrent 个 worker + max_queue 个排队位。"""

    def __init__(self, runner, max_concurrent=2, max_queue=20,
                 keep_finished=200):
        self._runner = runner
        self.max_concurrent = max(1, int(max_concurrent))
        self.max_queue = max(0, int(max_queue))
        self.keep_finished = max(10, int(keep_finished))
        self._q = queue.Queue()
        self._jobs = {}                 # id -> Job（插入序即提交序）
        self._lock = threading.Lock()
        self._workers = []
        self._started = False

    # ------------------------------------------------------------ 提交/取消
    def submit(self, payload, job_id=None) -> Job:
        with self._lock:
            queued = sum(1 for j in self._jobs.values()
                         if j.status == "queued")
            if queued >= self.max_queue and self._running_count() >= \
                    self.max_concurrent:
                raise QueueFull(
                    f"任务队列已满（排队 {queued}/{self.max_queue}），稍后再试")
            if queued >= self.max_queue + self.max_concurrent:
                raise QueueFull(
                    f"任务队列已满（排队 {queued}），稍后再试")
            job = Job(payload, job_id=job_id)
            self._jobs[job.id] = job
            self._prune_locked()
        self._ensure_workers()
        self._q.put(job)
        return job

    def cancel(self, job_id) -> bool:
        """只取消排队中的任务；running/done 返回 False（不强杀扫描）。"""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.status != "queued":
                return False
            job.status = "cancelled"
            job.finished_at = time.time()
            return True

    # ------------------------------------------------------------ 查询
    def _running_count(self):
        return sum(1 for j in self._jobs.values() if j.status == "running")

    def _positions_locked(self):
        pos, out = 0, {}
        for job in self._jobs.values():
            if job.status == "queued":
                pos += 1
                out[job.id] = pos
        return out

    def get(self, job_id):
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            return job.snapshot(self._positions_locked().get(job_id))

    def snapshot(self) -> list:
        with self._lock:
            positions = self._positions_locked()
            return [j.snapshot(positions.get(j.id))
                    for j in self._jobs.values()]

    def counts(self) -> dict:
        with self._lock:
            out = {"queued": 0, "running": 0, "done": 0,
                   "error": 0, "cancelled": 0,
                   "max_concurrent": self.max_concurrent,
                   "max_queue": self.max_queue}
            for j in self._jobs.values():
                out[j.status] = out.get(j.status, 0) + 1
            return out

    # ------------------------------------------------------------ worker
    def _ensure_workers(self):
        with self._lock:
            if self._started:
                return
            self._started = True
            for i in range(self.max_concurrent):
                t = threading.Thread(target=self._worker,
                                     name=f"wvs-queue-{i}", daemon=True)
                t.start()
                self._workers.append(t)

    def _prune_locked(self):
        finished = [j for j in self._jobs.values()
                    if j.status in ("done", "error", "cancelled")]
        for job in finished[:max(0, len(finished) - self.keep_finished)]:
            self._jobs.pop(job.id, None)

    def _worker(self):
        while True:
            job = self._q.get()
            try:
                with self._lock:
                    if job.status == "cancelled":
                        continue        # 排队时被取消，跳过不跑
                    job.status = "running"
                    job.started_at = time.time()

                def report(event, _job=job):
                    if isinstance(event, dict) and \
                            event.get("type") == "progress":
                        with self._lock:
                            _job.progress = {
                                "done": event.get("done", 0),
                                "total": event.get("total", 0),
                                "module": event.get("module", ""),
                                "findings": event.get("findings", 0),
                            }

                try:
                    self._runner(job, report)
                except Exception as e:          # noqa: BLE001
                    with self._lock:
                        job.status = "error"
                        job.error = str(e)
                else:
                    with self._lock:
                        if job.status == "running":
                            job.status = "done"
                finally:
                    with self._lock:
                        job.finished_at = time.time()
            finally:
                self._q.task_done()
