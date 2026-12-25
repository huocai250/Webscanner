"""
资产发现基础件（A组）：子域名候选生成、证书透明日志（crt.sh）解析、
TCP 端口并发探测。

设计约束：
- 纯函数优先（parse_* / expand_* / sanitize_*），网络动作全部可注入
  （fetcher / connector / resolver），单元测试用 mock，不扫外网。
- crt.sh 查询会把目标主域发给第三方服务，属于主动信息收集：
  只应由 passive=False 的模块在非被动模式下调用；本模块自身不做
  模式判定，调用方负责守卫（见 modules/subdomain.py）。
- 端口探测只做 TCP connect + 可选 banner 读取（发一个空行促使
  SMTP/POP3/FTP 等协议吐 banner），不做任何协议利用/口令尝试，
  与 --no-exploit 语义一致。
Author: 火柴 | GitHub: huocai250
"""
import re
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

# DNS 标签：字母数字开头/结尾，中间可含连字符，1~63 字符
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}$")

CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"


def valid_label(word: str) -> bool:
    return bool(word) and bool(_LABEL_RE.match(word.strip().lower()))


def valid_hostname(host: str) -> bool:
    return bool(host) and bool(_HOST_RE.match(host.strip().lower().rstrip(".")))


def clean_words(words) -> list:
    """清洗子域名字典：小写、去空白/注释/非法标签、保序去重。"""
    seen, out = set(), []
    for w in words or []:
        w = str(w).strip().lower().lstrip("*.").rstrip(".")
        if not w or w.startswith("#") or w in seen:
            continue
        # 允许字典里直接写多级标签（a.b），逐段校验
        if not all(valid_label(part) for part in w.split(".")):
            continue
        seen.add(w)
        out.append(w)
    return out


def expand_candidates(base: str, words) -> list:
    """字典词 -> 完整候选主机名（保序去重）。"""
    base = (base or "").strip().lower().rstrip(".")
    if not base:
        return []
    seen, out = set(), []
    for w in clean_words(words):
        host = f"{w}.{base}"
        if host not in seen:
            seen.add(host)
            out.append(host)
    return out


def parse_crtsh(payload, base: str) -> list:
    """解析 crt.sh JSON 响应，提取属于 base 的主机名（纯函数）。

    crt.sh 每条记录含 name_value（可多行、含 *. 通配）与 common_name。
    只保留 == base 或以 .base 结尾的合法主机名；通配符条目剥掉 *. 后
    保留其父域（*.api.example.com -> api.example.com 仍是真实资产线索）。
    """
    base = (base or "").strip().lower().rstrip(".")
    if not base or not isinstance(payload, list):
        return []
    found = set()
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        raw = []
        for key in ("name_value", "common_name"):
            val = entry.get(key)
            if isinstance(val, str):
                raw.extend(val.splitlines())
        for name in raw:
            host = name.strip().lower().rstrip(".")
            if host.startswith("*."):
                host = host[2:]
            if not host or "@" in host or " " in host:
                continue
            if host != base and not host.endswith("." + base):
                continue
            if valid_hostname(host):
                found.add(host)
    return sorted(found)


def fetch_crtsh(base: str, timeout: float = 15.0, fetcher=None,
                limit: int = 500) -> list:
    """查询 crt.sh 证书透明日志，返回主机名列表；失败返回 []（不抛）。

    fetcher(url, timeout) -> 已解析 JSON（list）或 None，可注入 mock。
    默认实现用 requests 直连 crt.sh（不走扫描会话：不带目标 Cookie/
    自定义头，避免把扫描身份泄给第三方）。
    """
    base = (base or "").strip().lower().rstrip(".")
    if not valid_hostname(base):
        return []
    url = CRTSH_URL.format(domain=base)
    try:
        if fetcher is not None:
            payload = fetcher(url, timeout)
        else:
            import requests
            resp = requests.get(
                url, timeout=timeout,
                headers={"User-Agent": "WebScanner-asset-discovery",
                         "Accept": "application/json"})
            if resp.status_code != 200:
                return []
            payload = resp.json()
    except Exception:                       # noqa: BLE001 - 第三方不可达不致命
        return []
    hosts = parse_crtsh(payload, base)
    if limit and limit > 0:
        hosts = hosts[:limit]
    return hosts


def parse_port_spec(spec) -> list:
    """解析端口规格：'80,443,8000-8002' / [80, '443'] -> 排序去重列表。

    非法片段忽略；范围过大（>1024 个）截断，防止误填 1-65535 拖垮扫描。
    """
    ports = set()
    if spec is None:
        return []
    if isinstance(spec, (int,)):
        spec = [spec]
    if isinstance(spec, str):
        spec = spec.split(",")
    for item in spec:
        s = str(item).strip()
        if not s:
            continue
        if "-" in s:
            lo, _, hi = s.partition("-")
            try:
                lo, hi = int(lo), int(hi)
            except ValueError:
                continue
            lo, hi = max(1, min(lo, hi)), min(65535, max(lo, hi))
            if hi - lo > 1024:
                hi = lo + 1024
            ports.update(range(lo, hi + 1))
        else:
            try:
                p = int(s)
            except ValueError:
                continue
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


def sanitize_banner(data, limit: int = 80) -> str:
    """banner 字节/文本 -> 单行可打印字符串（去控制字符）。"""
    if data is None:
        return ""
    if isinstance(data, (bytes, bytearray)):
        text = bytes(data).decode("utf-8", "ignore")
    else:
        text = str(data)
    text = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text)
    return " ".join(text.split())[:limit]


def tcp_probe(host: str, port: int, timeout: float = 3.0,
              grab_banner: bool = True):
    """单端口 TCP connect 探测。返回 banner 字符串（可为空）或 False=关闭。"""
    try:
        infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return False
    if not infos:
        return False
    family, socktype, proto, _canon, sockaddr = infos[0]
    sock = None
    try:
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(timeout)
        if sock.connect_ex(sockaddr) != 0:
            return False
        banner = ""
        if grab_banner:
            try:
                sock.settimeout(min(timeout, 1.0))
                # SMTP/POP3/FTP/MySQL 等需客户端先发一行才吐 banner；
                # 只发空行，不发任何协议命令/凭据（no-exploit）。
                sock.sendall(b"\r\n")
                banner = sanitize_banner(sock.recv(256))
            except Exception:               # noqa: BLE001
                pass
        return banner
    except Exception:                       # noqa: BLE001
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:               # noqa: BLE001
                pass


def probe_ports(host: str, ports, timeout: float = 3.0, workers: int = 32,
                connector=None) -> list:
    """并发探测一组端口，返回排序后的 [(port, banner), ...]（仅开放）。

    connector(host, port, timeout) -> banner str / False，可注入 mock；
    默认用 tcp_probe。单个端口异常不影响其余结果。
    """
    ports = parse_port_spec(list(ports)) if ports else []
    if not host or not ports:
        return []
    connect = connector or tcp_probe
    open_ports = []
    with ThreadPoolExecutor(max_workers=max(1, min(int(workers or 1), 128))) as ex:
        futs = {ex.submit(connect, host, p, timeout): p for p in ports}
        for fut in as_completed(futs):
            port = futs[fut]
            try:
                banner = fut.result()
            except Exception:               # noqa: BLE001
                banner = False
            if banner is not False and banner is not None:
                open_ports.append((port, sanitize_banner(banner)))
    return sorted(open_ports)
