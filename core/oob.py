"""
带外（OOB）回连信标（v14）

v13 的 Log4Shell / XXE / SSRF 只把 `--canary` 塞进载荷，能不能回连全靠用户自备域名，
默认占位域时这三类分支等于空跑。v14 提供两种真实信标：

  1. 远程模式（--oob-server http://host:8088）：兼容 interactsh 的 /register + /poll 协议，
     扫描器自己生成唯一子域并轮询回连记录。
  2. 本地模式（--oob-listen 0.0.0.0:8888）：进程内起一个 HTTP 监听，任何打到该地址的
     请求（DNS 做不到，但 HTTP/HTTPS 回连够用）都会被记录，适合内网自测与靶场。

两者都拿不到时退化为 no-op，模块继续用占位域跑，只是结论停在 INFO。
Author: 火柴 | GitHub: huocai250
"""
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
        hits = self.server.hits                     # type: ignore[attr-defined]
        with self.server.lock:                      # type: ignore[attr-defined]
            hits.append({"method": method, "path": self.path,
                         "time": time.time(),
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
        self.token = ""
        self._server = None
        self._thread = None
        self._hits = []
        self._lock = threading.Lock()
        self._init_remote() or self._init_local()

    # ---- 远程（interactsh 兼容）------------------------------------
    def _init_remote(self):
        server = (getattr(self.cfg, "oob_server", None) or "").rstrip("/")
        if not server:
            return False
        try:
            token = secrets.token_hex(8)
            url = f"{server}/register?token={token}"
            with urllib.request.urlopen(url, timeout=5) as r:
                data = json.loads(r.read().decode("utf-8", "replace") or "{}")
            domain = data.get("domain") or data.get("correlation_id") or ""
            if not domain:
                return False
            self.mode, self.domain, self.token = "remote", domain, token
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
            srv = ThreadingHTTPServer((host or "0.0.0.0", port), _BeaconHandler)
            srv.hits = self._hits                    # type: ignore[attr-defined]
            srv.lock = self._lock                    # type: ignore[attr-defined]
            self._thread = threading.Thread(target=srv.serve_forever, daemon=True,
                                            name="wvs-beacon")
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

    # ---- 查询 ------------------------------------------------------
    def usable(self) -> bool:
        return self.mode != "none"

    def hits(self, wait: float = 0.0):
        """回连记录；远程模式会轮询一次服务端。"""
        if self.mode == "remote":
            try:
                q = urllib.parse.urlencode({"id": self.token, "token": self.token})
                with urllib.request.urlopen(f"{self._server}/poll?{q}",
                                            timeout=max(3, wait or 3)) as r:
                    data = json.loads(r.read().decode("utf-8", "replace") or "[]")
                items = data.get("data", data) if isinstance(data, dict) else data
                if isinstance(items, list):
                    with self._lock:
                        self._hits.extend(items)
                    return list(self._hits)
            except Exception:
                pass
        elif wait:
            time.sleep(min(wait, 5))
        with self._lock:
            return list(self._hits)

    def close(self):
        if self.mode == "local" and self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass


class _NullOOBSession(OOBSession):
    """不启动任何东西的空实现，供禁用场景使用。"""

    def __init__(self):                              # noqa: D107
        self.cfg = None
        self.mode = "none"
        self.domain = ""
        self.token = ""

    def hits(self, wait: float = 0.0):
        return []


def build_oob(cfg):
    """按配置构造信标；都不满足时返回空实现（模块照常跑，结论停在 INFO）。"""
    sess = OOBSession(cfg)
    if sess.usable():
        from core.colors import log
        log("INFO", f"OOB 信标已就绪（{sess.mode}）: {sess.domain}")
        return sess
    return _NullOOBSession()
