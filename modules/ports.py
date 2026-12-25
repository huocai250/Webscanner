"""
端口扫描模块
Author: 火柴 | GitHub: huocai250
v4.0: 增加 banner 抓取以提高服务识别准确性
"""
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse
from core.scanner import BaseScanner
from core.colors import log

PORTS = {
    21:    ("FTP",           "HIGH",    "FTP 明文传输，存在凭据泄露风险"),
    22:    ("SSH",           "INFO",    "SSH 服务开放"),
    23:    ("Telnet",        "CRITICAL","Telnet 明文传输，高危协议"),
    25:    ("SMTP",          "LOW",     "SMTP 邮件服务"),
    53:    ("DNS",           "INFO",    "DNS 服务开放"),
    80:    ("HTTP",          "INFO",    "HTTP 服务"),
    110:   ("POP3",          "MEDIUM",  "POP3 邮件服务"),
    135:   ("MSRPC",         "HIGH",    "Windows RPC 服务，常见攻击面"),
    139:   ("NetBIOS",       "HIGH",    "NetBIOS，常见内网漏洞利用服务"),
    143:   ("IMAP",          "LOW",     "IMAP 邮件服务"),
    443:   ("HTTPS",         "INFO",    "HTTPS 服务"),
    445:   ("SMB",           "CRITICAL","SMB 服务，EternalBlue 等漏洞高发"),
    1433:  ("MSSQL",         "HIGH",    "MSSQL 数据库暴露"),
    1521:  ("Oracle",        "HIGH",    "Oracle 数据库暴露"),
    2181:  ("ZooKeeper",     "HIGH",    "ZooKeeper 未授权访问风险"),
    2375:  ("Docker API",    "CRITICAL","Docker Remote API 未授权访问"),
    3306:  ("MySQL",         "HIGH",    "MySQL 数据库暴露"),
    3389:  ("RDP",           "HIGH",    "RDP 远程桌面，暴力破解高发"),
    4848:  ("GlassFish",     "HIGH",    "GlassFish 管理控制台"),
    5432:  ("PostgreSQL",    "HIGH",    "PostgreSQL 数据库暴露"),
    5900:  ("VNC",           "HIGH",    "VNC 远程桌面服务"),
    6379:  ("Redis",         "CRITICAL","Redis 未授权访问高发端口"),
    7001:  ("WebLogic",      "HIGH",    "WebLogic 常见反序列化漏洞"),
    8080:  ("HTTP-Alt",      "LOW",     "HTTP 备用端口"),
    8161:  ("ActiveMQ",      "HIGH",    "ActiveMQ 管理台"),
    8443:  ("HTTPS-Alt",     "LOW",     "HTTPS 备用端口"),
    8888:  ("Jupyter",       "HIGH",    "Jupyter Notebook 可能未授权"),
    9200:  ("Elasticsearch", "CRITICAL","Elasticsearch 未授权访问高发"),
    9300:  ("ES Cluster",    "HIGH",    "Elasticsearch 集群通信端口"),
    11211: ("Memcached",     "CRITICAL","Memcached 未授权访问高发"),
    27017: ("MongoDB",       "CRITICAL","MongoDB 未授权访问高发"),
    50000: ("SAP",           "HIGH",    "SAP ICM 服务"),
    50070: ("Hadoop HDFS",   "HIGH",    "Hadoop HDFS NameNode"),
    69:    ("TFTP",          "MEDIUM",  "TFTP 无认证文件传输"),
    111:   ("RPCbind",       "MEDIUM",  "RPCbind/portmapper 暴露"),
    161:   ("SNMP",          "HIGH",    "SNMP，弱 community 可读设备信息"),
    389:   ("LDAP",          "MEDIUM",  "LDAP 目录服务"),
    512:   ("rexec",         "HIGH",    "rexec 明文远程执行"),
    513:   ("rlogin",        "HIGH",    "rlogin 明文远程登录"),
    514:   ("rsh/syslog",    "MEDIUM",  "rsh/syslog 服务"),
    873:   ("rsync",         "HIGH",    "rsync，常见未授权访问"),
    1099:  ("Java RMI",      "HIGH",    "Java RMI Registry，反序列化风险"),
    1900:  ("UPnP/SSDP",     "MEDIUM",  "UPnP SSDP，可被放大攻击"),
    2049:  ("NFS",           "HIGH",    "NFS 文件共享，常见未授权"),
    2379:  ("etcd",          "CRITICAL","etcd 未授权访问，K8s 凭据风险"),
    3000:  ("Node/Grafana",  "MEDIUM",  "常见开发/Grafana 端口"),
    4444:  ("Metasploit",    "HIGH",    "常见反弹/后门端口"),
    5000:  ("Flask/UPnP",    "LOW",     "常见开发服务端口"),
    5601:  ("Kibana",        "HIGH",    "Kibana，可能未授权"),
    5984:  ("CouchDB",       "CRITICAL","CouchDB 未授权访问高发"),
    6082:  ("Varnish",       "MEDIUM",  "Varnish 管理端口"),
    8000:  ("HTTP-Dev",      "LOW",     "常见开发 HTTP 端口"),
    8009:  ("AJP",           "HIGH",    "Tomcat AJP，Ghostcat CVE-2020-1938"),
    8069:  ("Odoo",          "MEDIUM",  "Odoo ERP 服务"),
    8081:  ("Nexus/HTTP",    "MEDIUM",  "Nexus/备用 HTTP"),
    8500:  ("Consul",        "HIGH",    "Consul，可能未授权"),
    9000:  ("PHP-FPM/SonarQube","HIGH", "PHP-FPM/SonarQube 等"),
    9092:  ("Kafka",         "MEDIUM",  "Kafka broker"),
    9090:  ("Prometheus",    "MEDIUM",  "Prometheus，可能未授权"),
    9418:  ("Git daemon",    "MEDIUM",  "Git 协议服务"),
    10000: ("Webmin",        "HIGH",    "Webmin 管理面板"),
    15672: ("RabbitMQ",      "HIGH",    "RabbitMQ 管理台"),
    27018: ("MongoDB-shard", "CRITICAL","MongoDB 分片端口"),
    28017: ("MongoDB-web",   "HIGH",    "MongoDB HTTP 状态页"),
    50030: ("Hadoop JT",     "HIGH",    "Hadoop JobTracker"),
    61616: ("ActiveMQ-JMS",  "HIGH",    "ActiveMQ JMS 端口"),
}


# 高危服务端口：开放本身值得人工确认（但不等于「未授权」）
HIGH_RISK_PORTS = {
    23, 135, 139, 445, 873, 111, 1433, 2049, 2181, 2375, 2379, 3306, 3389,
    5432, 5601, 5900, 5984, 6379, 7001, 8161, 8500, 8888, 9200, 9300,
    11211, 15672, 27017, 27018, 50000, 50070,
}

# 可「带内验证」的未授权服务：(探测路径, 正文签名, 说明, 等级)
UNAUTH_RULES = {
    9200: ("/", ("cluster_name", "You Know, for Search"),
           "Elasticsearch 未授权访问（可读取集群信息）", "CRITICAL"),
    2375: ("/version", ("ApiVersion", "\"Version\""),
           "Docker Remote API 未授权访问", "CRITICAL"),
    2379: ("/version", ("etcdserver", "etcd cluster"),
           "etcd 未授权访问（K8s 凭据风险）", "HIGH"),
    5601: ("/", ("kbn-name", "kibana"),
           "Kibana 可未授权访问", "HIGH"),
}


class PortScanner(BaseScanner):
    name = "ports"
    passive = False   # 主动连接目标端口，非被动

    def run(self):
        hostname = urlparse(self.target).hostname or ""
        if not hostname:
            log("WARN", "无法解析目标主机，跳过端口扫描")
            return
        if not self.config.in_scope(self.target):
            log("SKIP", "目标不在作用域内，跳过端口扫描")
            return
        log("INFO", f"端口扫描 ({len(PORTS)} 个目标端口)...")

        open_ports = []
        workers = max(1, min(self.threads * 2, 64))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = {ex.submit(self._scan, hostname, p): p for p in PORTS}
            for fut in as_completed(futures):
                port = futures[fut]
                try:
                    banner = fut.result()
                except Exception:
                    banner = False
                if banner is not False:
                    open_ports.append((port, banner))

        for port, banner in sorted(open_ports):
            self._report(hostname, port, banner)
        if not open_ports:
            log("INFO", "  未发现开放端口")

    def _report(self, host, port, banner):
        name, table_sev, desc = PORTS[port]
        severity = "INFO"
        detail = f"开放端口: {port}/{name} — {desc}"
        evidence = banner or ""

        if port in HIGH_RISK_PORTS and table_sev in ("CRITICAL", "HIGH"):
            # 端口开放只是「存在服务」，未做协议交互前不足以定级为高危
            severity = "LOW"
            detail = (f"高危服务端口开放: {port}/{name} — {desc}"
                      "（仅探测到端口开放，需人工验证是否可未授权访问）")

        rule = UNAUTH_RULES.get(port)
        if rule:
            path, signs, what, sev = rule
            ok, body = self._probe_http(host, port, path, signs)
            if ok:
                severity = sev
                detail = f"{what}（{port}/{name}）"
                evidence = body[:160]

        icon = "VULN" if severity in ("CRITICAL", "HIGH") else \
               "WARN" if severity in ("MEDIUM", "LOW") else "OK"
        extra = f" | Banner: {banner}" if banner else ""
        log(icon, f"端口 {port}/{name} 开放 — {detail}{extra}")
        self.add("端口扫描", severity, detail, evidence=evidence,
                 url=f"{host}:{port}",
                 confidence="确认" if severity in ("CRITICAL", "HIGH") else "疑似")

    def _probe_http(self, host, port, path, signs):
        """带内验证：确认该端口上确实是我们以为的服务（而非只看端口开着）。"""
        for scheme in ("http", "https"):
            url = f"{scheme}://{host}:{port}{path}"
            r = self.get(url, timeout=min(self.timeout, 5.0),
                         allow_redirects=False, verify=False,
                         anonymous=True, scope_ports={port})
            if r is None:
                continue
            body = (r.text or "")[:2000]
            if 200 <= r.status_code < 400 and any(s in body for s in signs):
                return True, body
        return False, ""

    def _scan(self, host, port):
        """返回 False=关闭；否则返回 banner 字符串（可能为空）。"""
        timeout = min(max(self.timeout, 1.0), 3.0)
        try:
            info = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
        except (socket.gaierror, OSError):
            return False
        if not info:
            return False
        family, socktype, proto, _canon, sockaddr = info[0]

        sock = None
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(timeout)
            if sock.connect_ex(sockaddr) != 0:
                return False
            banner = ""
            try:
                sock.settimeout(min(timeout, 1.0))
                # 部分协议（SMTP/POP3/FTP/MySQL）需要客户端先发一行才吐 banner
                sock.sendall(b"\r\n")
                data = sock.recv(256)
                banner = data.decode("utf-8", "ignore").strip()
                banner = banner.replace("\r", " ").replace("\n", " ")[:80]
            except Exception:
                pass
            return banner
        except Exception:
            return False
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
