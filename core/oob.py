"""
带外（OOB）回连信标（v14）

v13 的 Log4Shell / XXE / SSRF 只把 `--canary` 塞进载荷，能不能回连全靠用户自备域名，
默认占位域时这三类分支等于空跑。v14 提供两种真实信标：

  1. 远程模式（--oob-server http://host:8088）：兼容 interactsh 的 /register + /poll 协议，
     扫描器自己生成唯一子域并轮询回连记录。
  2. 本地模式（--oob-listen 0.0.0.0:8888）：进程内起一个 HTTP 监听，任何打到该地址的
     请求（DNS 做不到，但 HTTP/HTTPS 回连够用）都会被记录，适合内网自测与靶场。

两者都拿不到时退化为 no-op，模块继续用占位域跑，只是结论停在 INFO。

唯一 token 关联：每个 ScanContext（即每个目标）一份 OOBSession，
会话有唯一 base token；模块用 register(label, target) 再领一个
子 token 嵌进载荷（远程作子域标签、本地作 URL 路径段），回连
按 token 归属到具体模块/目标。此前所有模块共用一个 domain、
本地监听任何请求都算回连，路人扫描/其它目标的回连都会被算到
当前目标头上；远程 hits() 每轮询一次就把同一批记录重复 extend，
回连次数越查越多。现：hits 按记录身份去重，本地同源重复请求
短窗内只计一次，close() 真正关监听并回收线程（ScanContext.close
会调用，重复调用安全）。
Author: 火柴 | GitHub: huocai250
"""
import hashlib
import json
import secrets
import socket
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _BeaconHandler(BaseHTTPRequestHandler):
    server_version = "wvs-beacon"

    def _record(self, method):
        length = 0
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 4096)
        except (TypeError, ValueError):
            length = 0
        if length:
            try:
                self.rfile.read(length)
            except Exception:
                pass
        session = self.server.session               # type: ignore[attr-defined]
        session._record_local_hit({
            "method": method, "path": self.path,
            "host": self.headers.get("Host", "")[:200],
            "time": time.time(),
            "remote": self.client_address[0] if self.client_address else "",
            "ua": self.headers.get("User-Agent", "")[:200]})
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._record("GET")

    def do_POST(self):
        self._record("POST")

    def do_HEAD(self):
        self._record("HEAD")

    def log_message(self, *args):                   # noqa: D102 - 静默
        pass


class OOBSession:
    """统一的带外信标接口；domain 供模块拼载荷，hits() 取回连记录。"""

    def __init__(self, cfg):
        self.cfg = cfg
        self.mode = "none"
        self.domain = ""
        # 每目标（每会话）唯一 base token；远程注册也用它
        self.token = secrets.token_hex(8)
        self._server = None
        self._thread = None
        self._hits = []
        self._hit_keys = set()
        self._tokens = {}                   # token -> {label, target}
        self._counter = 0
        self._closed = False
        self._lock = threading.Lock()
        if cfg is not None:
            self._init_remote() or self._init_local()

    # ---- 远程（interactsh 兼容）------------------------------------
    def _init_remote(self):
        server = (getattr(self.cfg, "oob_server", None) or "").rstrip("/")
        if not server:
            return False
        try:
            url = f"{server}/register?token={self.token}"
            with urllib.request.urlopen(url, timeout=5) as r:
                data = json.loads(r.read().decode("utf-8", "replace") or "{}")
            domain = data.get("domain") or data.get("correlation_id") or ""
            if not domain:
                return False
            self.mode, self.domain = "remote", domain
            self._server = server
            return True
        except Exception:
            return False

    # ---- 本地监听 --------------------------------------------------
    def _init_local(self):
        addr = getattr(self.cfg, "oob_listen", None)
        if not addr:
            return False
        try:
            host, _, port = addr.rpartition(":")
            port = int(port or 0)
            srv = ThreadingHTTPServer((host or "0.0.0.0", port),
                                      _BeaconHandler)
            srv.session = self                       # type: ignore[attr-defined]
            self._thread = threading.Thread(target=srv.serve_forever,
                                            daemon=True, name="wvs-beacon")
            self._thread.start()
            self._server = srv
            ip = self._local_ip() if host in ("0.0.0.0", "") else host
            self.domain = f"{ip}:{srv.server_address[1]}"
            self.mode = "local"
            return True
        except Exception:
            return False

    @staticmethod
    def _local_ip() -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            return "127.0.0.1"

    # ---- 唯一 token 关联 -------------------------------------------
    def register(self, label: str = "", target: str = "") -> str:
        """领一个唯一子 token 并登记归属（模块/目标），供载荷嵌入。

        token 只含小写字母数字与连字符，可作 DNS 标签或路径段。
        """
        with self._lock:
            self._counter += 1
            token = (f"{self.token}-{self._counter}-"
                     f"{secrets.token_hex(3)}")
            self._tokens[token] = {"label": label or "",
                                   "target": target or ""}
            return token

    def callback_host(self, token: str = "") -> str:
        """带 token 的回连主机：远程作子域，本地主机不变（token 走路径）。"""
        if not self.usable():
            return ""
        if self.mode == "remote" and token:
            return f"{token}.{self.domain}"
        return self.domain

    def callback_url(self, token: str = "", scheme: str = "http") -> str:
        """带 token 的完整回连 URL（本地 token 在路径段里）。"""
        host = self.callback_host(token)
        if not host:
            return ""
        if self.mode == "local" and token:
            return f"{scheme}://{host}/{token}"
        return f"{scheme}://{host}/"

    # ---- 回连记录（去重）------------------------------------------
    @staticmethod
    def _hit_key(hit: dict) -> str:
        for field in ("id", "full-id", "unique-id", "uuid"):
            if hit.get(field):
                return f"id:{hit[field]}"
        raw = json.dumps(hit, sort_keys=True, default=str)
        return "sha:" + hashlib.sha256(raw.encode()).hexdigest()

    def _add_hits(self, items) -> int:
        """加入回连记录并去重，返回新增条数。"""
        added = 0
        with self._lock:
            for item in items or []:
                if not isinstance(item, dict):
                    item = {"raw": str(item)}
                key = self._hit_key(item)
                if key in self._hit_keys:
                    continue                # 远程轮询重复返回同一批
                self._hit_keys.add(key)
                self._hits.append(self._associate_locked(item))
                added += 1
        return added

    def _associate_locked(self, hit: dict) -> dict:
        # 调用方已持有 _lock；逻辑同 _associate 但不重复加锁
        blob = " ".join(str(hit.get(k, "")) for k in
                        ("path", "host", "full-id", "correlation-id",
                         "domain", "raw-request", "raw_request"))
        for token, meta in self._tokens.items():
            if token in blob:
                return dict(hit, token=token, label=meta["label"],
                            target=meta["target"], associated=True)
        if self.token and self.token in blob:
            return dict(hit, token=self.token, label="", target="",
                        associated=True)
        return dict(hit, token="", label="", target="", associated=False)

    def _record_local_hit(self, hit: dict):
        """本地监听回连：同源同 token 的重试短窗内只计一次。"""
        with self._lock:
            for old in reversed(self._hits[-20:]):
                if (old.get("method") == hit["method"]
                        and old.get("path") == hit["path"]
                        and old.get("remote") == hit["remote"]
                        and old.get("ua") == hit["ua"]
                        and hit["time"] - old.get("time", 0) < 2.0):
                    return
            key = self._hit_key(hit)
            if key in self._hit_keys:
                return
            self._hit_keys.add(key)
            self._hits.append(self._associate_locked(hit))

    # ---- 查询 ------------------------------------------------------
    def usable(self) -> bool:
        return self.mode != "none" and not self._closed

    def hits(self, wait: float = 0.0, token: str = None):
        """回连记录；远程模式会轮询一次服务端（结果去重）。

        token 给定时只返回该 token 关联的回连——其它模块/目标/
        路人的回连不算到当前检测头上。
        """
        if self.mode == "remote" and not self._closed:
            try:
                q = urllib.parse.urlencode({"id": self.token,
                                            "token": self.token})
                with urllib.request.urlopen(f"{self._server}/poll?{q}",
                                            timeout=max(3, wait or 3)) as r:
                    data = json.loads(r.read().decode("utf-8", "replace")
                                      or "[]")
                items = data.get("data", data) if isinstance(data, dict) \
                    else data
                if isinstance(items, list):
                    self._add_hits(items)
            except Exception:
                pass
        elif wait and not self._closed:
            time.sleep(min(wait, 5))
        with self._lock:
            out = list(self._hits)
        if token:
            out = [h for h in out if h.get("token") == token]
        return out

    def close(self):
        """关闭本地监听并回收线程；重复调用安全，关后 hits 仍可查。"""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            server, thread = self._server, self._thread
            if self.mode == "local":
                self._server = None
                self._thread = None
        if self.mode == "local" and server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=3)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class _NullOOBSession(OOBSession):
    """不启动任何东西的空实现，供禁用场景使用。"""

    def __init__(self):                              # noqa: D107
        super().__init__(None)

    def hits(self, wait: float = 0.0, token: str = None):
        return []


def build_oob(cfg):
    """按配置构造信标；都不满足时返回空实现（模块照常跑，结论停在 INFO）。"""
    sess = OOBSession(cfg)
    if sess.usable():
        from core.colors import log
        log("INFO", f"OOB 信标已就绪（{sess.mode}）: {sess.domain}")
        return sess
    sess.close()
    return _NullOOBSession()
