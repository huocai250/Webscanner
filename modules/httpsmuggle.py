"""
HTTP 请求走私时序探测（CL.TE / TE.CL，只探测确认，绝不投毒/劫持）
Author: 火柴 | GitHub: huocai250

原理（时序法，PortSwigger 同款思路）：前端与后端对 Content-Length /
Transfer-Encoding 的优先级不一致时，构造一个「一端认为已完整、另一端
认为还差几个字节」的请求，等待的那一端会挂住连接，响应明显延迟：

  CL.TE（前端用 CL、后端用 TE）：
      Content-Length: 4 + Transfer-Encoding: chunked，正文 "1\\r\\nA\\r\\nX"
      前端按 CL 只转发前 4 字节 "1\\r\\nA"；后端按 chunked 解析，
      chunk 数据 A 后缺 CRLF 收尾 -> 等待 -> 延迟。
  TE.CL（前端用 TE、后端用 CL）：
      Content-Length: 6 + Transfer-Encoding: chunked，正文 "0\\r\\n\\r\\nX"
      前端按 chunked 读到终止块即转发（正文 5 字节）；后端按 CL=6
      还差 1 字节 -> 等待 -> 延迟。

安全边界（硬约束）：
  * 只做时序确认：正文只有 chunk 框架字节与单个 'X'，**不含任何
    嵌入的第二请求**（无请求行、无走私前缀），不存在投毒/劫持后续
    用户请求的载荷。
  * 每条探针独占一条新连接、带 Connection: close，测完立即关闭；
    不复用连接、不在同一连接上发第二个请求——后端等不到的字节随
    连接关闭被丢弃，不会拼到别人的请求上。
  * passive 模式不运行（passive=False，引擎层过滤 + run() 内再守卫）；
    配置了代理时跳过（裸 socket 会绕过代理，不许静默直连）；
    只连目标自身的 host:port 并先过作用域校验。
  * 次数封顶：2 条基线 + 每种探针最多 2 次（首次延迟才复测确认），
    受全局请求预算与限速器约束。
"""
import socket
import ssl
import statistics
import time
from urllib.parse import urlparse

from core.categories import Category
from core.colors import log
from core.scanner import BaseScanner

# 探针种类（registry.PAYLOAD_TABLE 统计本常量）
PROBES = ("CL.TE", "TE.CL")

# 正文常量：只有 chunk 框架 + 单字节填充，绝不含请求行（见模块头）
_CL_TE_BODY = b"1\r\nA\r\nX"     # CL=4 时前端只转发 "1\r\nA"
_TE_CL_BODY = b"0\r\n\r\nX"      # TE 终止块后多 1 字节，CL=6 时后端差 1 字节


def build_baseline(kind, host_header, path):
    """正常请求基线：kind='cl' 纯 Content-Length，kind='te' 纯 chunked。"""
    head = (f"POST {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\n"
            "Connection: close\r\n")
    if kind == "te":
        return (head + "Transfer-Encoding: chunked\r\n\r\n").encode() \
            + b"4\r\ntest\r\n0\r\n\r\n"
    body = b"wvs=probe"
    return (head + f"Content-Length: {len(body)}\r\n\r\n").encode() + body


def build_probe(kind, host_header, path):
    """构造 CL.TE / TE.CL 时序探针字节（不含任何嵌入请求）。"""
    head = (f"POST {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\n"
            "Connection: close\r\n"
            "Transfer-Encoding: chunked\r\n")
    if kind == "CL.TE":
        return (head + "Content-Length: 4\r\n\r\n").encode() + _CL_TE_BODY
    if kind == "TE.CL":
        return (head + "Content-Length: 6\r\n\r\n").encode() + _TE_CL_BODY
    raise ValueError(f"未知探针类型: {kind}")


def classify_timing(baseline, probe, abs_threshold=2.0, ratio=3.0):
    """时序判定（纯函数）：探针耗时显著高于基线才算延迟。

    baseline/probe 为秒。要求同时满足绝对增量与倍率，避免基线本身
    很慢（慢站）时把正常抖动报成走私，也避免基线极快时 50ms 抖动
    被倍率放大误报。
    """
    if baseline is None or probe is None:
        return False
    baseline = max(float(baseline), 0.001)
    probe = float(probe)
    return (probe - baseline >= abs_threshold
            and probe >= baseline * ratio)


class HTTPSmuggleScanner(BaseScanner):
    name = "httpsmuggle"
    passive = False            # 原始 socket 主动探测，被动模式不运行

    # 默认时序参数（可用 config.smuggle_wait / smuggle_threshold 覆盖，
    # 本地靶场测试把阈值调小即可，不必真等数秒）
    DEFAULT_WAIT = 6.0         # 单条探针最多等多久（秒）
    DEFAULT_THRESHOLD = 2.0    # 相对基线的最小延迟增量（秒）
    RATIO = 3.0

    @classmethod
    def payloads(cls):
        return len(PROBES) + 2     # 2 种探针 + 2 条基线

    def run(self):
        log("INFO", "HTTP 请求走私时序探测（CL.TE/TE.CL，只确认存在）...")
        if getattr(self.config, "passive", False):
            log("INFO", "  被动模式跳过走私探测")
            return
        if getattr(self.config, "proxy", None):
            # 裸 socket 无法走 HTTP 代理，静默直连会绕过用户代理意图
            log("INFO", "  已配置代理，跳过裸 socket 走私探测（避免绕过代理）")
            return
        target = self._target_parts()
        if target is None:
            log("INFO", "  目标地址不可解析，跳过走私探测")
            return
        scheme, host, port, host_header, path = target
        if self._scope_blocked(self.target):
            return

        wait = float(getattr(self.config, "smuggle_wait", 0) or self.DEFAULT_WAIT)
        wait = max(0.5, min(wait, 30.0))
        threshold = float(getattr(self.config, "smuggle_threshold", 0)
                          or self.DEFAULT_THRESHOLD)
        threshold = max(0.05, threshold)

        baselines = []
        for kind in ("cl", "te"):
            elapsed = self._timed_send(
                build_baseline(kind, host_header, path),
                scheme, host, port, wait)
            if elapsed is not None:
                baselines.append(elapsed)
        if not baselines:
            log("INFO", "  基线请求无响应，跳过走私判定")
            return
        baseline = statistics.median(baselines)
        # 基线本身就贴着等待上限：目标太慢，时序法无分辨力，不硬判
        if baseline >= wait - threshold:
            log("INFO", f"  基线耗时 {baseline:.2f}s 过高，时序判定不可靠，跳过")
            return
        log("INFO", f"  基线耗时 {baseline:.2f}s，逐个发送 CL.TE/TE.CL 探针")

        for kind in PROBES:
            first = self._timed_send(
                build_probe(kind, host_header, path), scheme, host, port, wait)
            if not classify_timing(baseline, first, threshold, self.RATIO):
                continue
            # 首次延迟只算疑似：同条件复测一次，两次都延迟才上报，
            # 排除单次网络抖动/后端 GC 停顿。
            second = self._timed_send(
                build_probe(kind, host_header, path), scheme, host, port, wait)
            confirmed = classify_timing(baseline, second, threshold, self.RATIO)
            severity = "HIGH" if confirmed else "MEDIUM"
            confidence = "疑似"     # 时序法本质是旁证，不冒充确认
            log("VULN", f"[HTTP 走私 {kind}] 基线 {baseline:.2f}s "
                        f"探针 {first:.2f}s"
                        + (f"/{second:.2f}s" if second is not None else ""))
            self.add(
                Category.HTTP_SMUGGLING, severity,
                f"疑似 HTTP 请求走私（{kind}）：前后端对 Content-Length/"
                f"Transfer-Encoding 优先级不一致，{kind} 时序探针响应"
                f"延迟 {first:.2f}s（基线 {baseline:.2f}s）"
                + ("，复测同样延迟" if confirmed else "，复测未复现"),
                evidence=(f"baseline={baseline:.3f}s probe1={first:.3f}s "
                          f"probe2={second if second is None else round(second, 3)}s "
                          f"threshold=+{threshold}s @ {self.target}"),
                url=self.target, confidence=confidence,
                tag=f"httpsmuggle:{kind.lower()}")

    # ---- 目标解析 ----------------------------------------------------
    def _target_parts(self):
        parsed = urlparse(self.target)
        scheme = (parsed.scheme or "http").lower()
        host = parsed.hostname
        if not host or scheme not in ("http", "https"):
            return None
        port = parsed.port or (443 if scheme == "https" else 80)
        host_header = parsed.netloc
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        return scheme, host, port, host_header, path

    # ---- 原始 socket 发送（独占连接，测完即关）------------------------
    def _timed_send(self, payload, scheme, host, port, wait):
        """发一条原始请求并计时到响应结束/超时；失败返回 None。

        计时口径：从 send 完成到连接关闭或等待上限。延迟型探针的
        特征正是「服务端挂住不回」，所以等到上限本身就是信号，
        此时返回 wait（而非 None）。
        """
        if self._budget_exceeded():
            return None
        self.ctx.limiter.wait()
        sock = None
        try:
            sock = socket.create_connection((host, port), timeout=wait)
            if scheme == "https":
                context = ssl.create_default_context()
                if not getattr(self.config, "verify_ssl", False):
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(sock, server_hostname=host)
            sock.settimeout(wait)
            start = time.monotonic()
            sock.sendall(payload)
            self.result.incr_requests()
            deadline = start + wait
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return wait
                sock.settimeout(remaining)
                try:
                    chunk = sock.recv(4096)
                except (socket.timeout, TimeoutError):
                    return wait
                if not chunk:            # 服务端关闭：响应结束
                    return time.monotonic() - start
                # 收到数据继续读到关闭/超时：走私延迟表现为长时间无数据，
                # 正常响应会很快发完并因 Connection: close 断开。
        except OSError:
            return None
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
