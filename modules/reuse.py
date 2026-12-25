"""
凭据复用探测（v14）
Author: 火柴 | GitHub: huocai250

思路：
  * 只消费 war 里已经拿到的凭据（self.ctx.store.creds），不再造字典；
  * 对同一主机 / 同网段的目标端口逐个尝试复用：
      6379 → 直接 RESP AUTH/PING（复用 modules/redis_exploit.py 的 RedisClient）
      3306 → 复用 MySQLClient 走一次握手 + login
      8080 / 9200 → HTTP Basic 认证 GET /
      22   → paramiko（可选依赖，没装就跳过）
  * 命中 → CRITICAL（Category.REUSE），证据里写清「<服务> 复用成功：user@host:port」，
    并把凭据落回战利品仓库，方便后续模块继续用；
  * 没有任何凭据时直接 return，一个包都不发。
"""
import base64
import socket

from core.scanner import BaseScanner
from core.categories import Category
from core.colors import log

from modules.mysql_exploit import MySQLClient, MySQLError
from modules.redis_exploit import RedisClient

try:                                  # 可选依赖：没装也要能跑
    import paramiko
except ImportError:                   # pragma: no cover - 环境相关
    paramiko = None

# 端口 → 服务名
TARGET_SERVICES = {
    22: "ssh",
    3306: "mysql",
    6379: "redis",
    5432: "postgres",
    8080: "http-basic",
    9200: "elasticsearch-basic",
}
DEFAULT_REUSE_PORTS = "22,3306,6379,5432,8080,9200"
MAX_ATTEMPTS = 120                    # 复用尝试总量上限，避免无限发包
CONNECT_TIMEOUT = 3.0


def parse_ports(text: str):
    """把 "22,3306,6379" 解析成端口列表（去重、排序、忽略非法项）。"""
    ports = []
    for item in str(text or "").replace(";", ",").split(","):
        item = item.strip()
        if not item.isdigit():
            continue
        port = int(item)
        if 0 < port < 65536 and port not in ports:
            ports.append(port)
    return sorted(ports)


def basic_auth_header(user: str, secret: str) -> str:
    """生成 HTTP Basic 认证头（单测用）。"""
    raw = f"{user}:{secret}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def same_segment(host_a: str, host_b: str) -> bool:
    """判断两个地址是否同主机 / 同 /24 网段（域名只做相等比较）。"""
    if not host_a or not host_b:
        return False
    if host_a == host_b:
        return True
    parts_a = host_a.split(".")
    parts_b = host_b.split(".")
    if len(parts_a) != 4 or len(parts_b) != 4:
        return False
    if not all(p.isdigit() for p in parts_a + parts_b):
        return False
    return parts_a[:3] == parts_b[:3]


class ReuseScanner(BaseScanner):
    name = "reuse"
    passive = False                   # 要发包，不能标成纯被动

    @classmethod
    def payloads(cls) -> int:
        """自报可复用服务种类条数（registry.checks_total 用）。"""
        return len(TARGET_SERVICES)

    def run(self):
        creds = list(getattr(self.ctx.store, "creds", []) or [])
        if not creds:
            log("INFO", "凭据复用：仓库里还没有凭据，跳过")
            return
        target = self.config.host()
        if not target:
            log("WARN", "凭据复用：无法解析目标主机，跳过")
            return
        ports = parse_ports(getattr(self.config, "reuse_ports",
                                    DEFAULT_REUSE_PORTS))
        if not ports:
            log("WARN", "凭据复用：reuse_ports 为空，跳过")
            return
        log("INFO", f"凭据复用：{len(creds)} 条凭据 x {len(ports)} 个端口"
                    f"（{','.join(str(p) for p in ports)}）")

        attempts = 0
        seen = set()
        for cred in creds:
            user = cred.get("user") or ""
            secret = cred.get("secret")
            if secret is None:
                continue
            src_host = cred.get("host") or ""
            hosts = [target]
            if src_host and src_host != target and same_segment(src_host,
                                                               target):
                hosts.append(src_host)
            for host in hosts:
                for port in ports:
                    key = (host, port, user)
                    if key in seen:
                        continue
                    seen.add(key)
                    service = TARGET_SERVICES.get(port, "unknown")
                    if not self._port_open(host, port):
                        continue
                    if attempts >= MAX_ATTEMPTS:
                        log("WARN", "凭据复用：达到尝试上限，提前结束")
                        return
                    attempts += 1
                    if self._try(service, host, port, user, secret):
                        attempts = MAX_ATTEMPTS

    # ---------- 基础 ----------
    @staticmethod
    def _port_open(host, port, timeout=CONNECT_TIMEOUT):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                return s.connect_ex((host, port)) == 0
        except OSError:
            return False

    # ---------- 分发 ----------
    def _try(self, service, host, port, user, secret) -> bool:
        try:
            if service == "redis":
                ok = self._try_redis(host, port, secret)
            elif service == "mysql":
                ok = self._try_mysql(host, port, user, secret)
            elif service in ("http-basic", "elasticsearch-basic"):
                ok = self._try_http(host, port, user, secret)
            elif service == "ssh":
                ok = self._try_ssh(host, port, user, secret)
            elif service == "postgres":
                ok = False            # 未实现：PostgreSQL 握手需要 md5/scram 协商
            else:
                ok = False
        except Exception as exc:      # noqa: BLE001 - 复用探测不能中断全局
            log("WARN", f"凭据复用：{host}:{port} {service} 探测异常 {exc}")
            return False
        if ok:
            self._report(service, host, port, user, secret)
        return ok

    def _report(self, service, host, port, user, secret):
        detail = f"{service} 复用成功：{user}@{host}:{port}"
        log("VULN", detail)
        self.add(Category.REUSE, "CRITICAL", detail,
                 evidence=f"复用凭据 user={user!r} secret={secret!r} "
                          f"来自 {service}@{host}:{port}",
                 url=(f"http://{host}:{port}/" if service.endswith("-basic")
                      else f"{service}://{host}:{port}"),
                 confidence="确认", tag=f"reuse:{service}:{host}:{port}:{user}")
        self.ctx.store.add_cred(host, service, user, secret,
                                note="凭据复用命中")

    # ---------- 各协议 ----------
    def _try_redis(self, host, port, secret):
        client = RedisClient(host, port, timeout=CONNECT_TIMEOUT)
        try:
            client.connect()
            if secret:
                resp = client.cmd("AUTH", secret)
                if isinstance(resp, Exception):
                    return False
            return client.ping()
        except (OSError, ConnectionError, ValueError):
            return False
        finally:
            client.close()

    def _try_mysql(self, host, port, user, secret):
        client = MySQLClient(host, port=port, timeout=CONNECT_TIMEOUT)
        try:
            client.handshake()
            return bool(client.login(user, secret))
        except MySQLError:
            return False
        except (OSError, ValueError):
            return False
        finally:
            try:
                client.close()
            except Exception:                     # noqa: BLE001
                pass

    def _try_http(self, host, port, user, secret):
        """先做无凭据基线：不带认证就 200 说明该端口本来就不鉴权，
        此时「复用成功」无从证明，不再发包；基线 401/403 才发带凭据的请求。"""
        url = f"http://{host}:{port}/"
        try:
            baseline = self.get(url, anonymous=True, scope_ports={port})
        except Exception:                         # noqa: BLE001 - 作用域/预算拦截
            return False
        if baseline is None:
            return False
        base_status = getattr(baseline, "status_code", 0)
        if base_status == 200:
            log("INFO", f"凭据复用：{host}:{port} 无需认证即返回 200，跳过")
            return False
        if base_status not in (401, 403):
            return False
        headers = {"Authorization": basic_auth_header(user, secret)}
        try:
            resp = self.get(url, headers=headers, anonymous=True,
                            scope_ports={port})
        except Exception:                         # noqa: BLE001 - 作用域/预算拦截
            return False
        if resp is None:
            return False
        status = getattr(resp, "status_code", 0)
        if status not in (200, 201, 301, 302):
            return False
        body = (getattr(resp, "text", "") or "")[:2000].lower()
        return "unauthorized" not in body

    def _try_ssh(self, host, port, user, secret):
        if paramiko is None:
            log("INFO", "凭据复用：未安装 paramiko，跳过 SSH 复用")
            return False
        transport = None
        try:
            transport = paramiko.Transport((host, port))
            transport.banner_timeout = CONNECT_TIMEOUT
            transport.connect(username=user, password=secret,
                              timeout=CONNECT_TIMEOUT, allow_agent=False,
                              look_for_keys=False)
            return True
        except paramiko.AuthenticationException:
            return False
        except Exception:                         # noqa: BLE001 - 连接/协议异常
            return False
        finally:
            if transport is not None:
                try:
                    transport.close()
                except Exception:                 # noqa: BLE001
                    pass
