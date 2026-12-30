"""
子域名枚举模块（主动 / 需网络与授权）
Author: 火柴 | GitHub: huocai250

基于字典对目标主域做 DNS 解析枚举，发现存活子域名。属于信息收集/攻击面
梳理，请仅在获得授权、且这些子域属于目标范围时使用。

说明：仅做 DNS 解析（socket.getaddrinfo，A/AAAA 记录），不对子域发起进一步
扫描；如需扫描发现的子域，请在授权范围内单独指定目标。
解析前会先探测泛解析（wildcard DNS），把「任意随机子域都指向的 IP」过滤掉，
避免泛解析域名产生几十条假结果。

A组增强：字典扩充 + 证书透明日志（crt.sh）候选合并。crt.sh 查询会把主域
发给第三方，属于主动信息收集：本模块 passive=False，被动模式下引擎不跑；
config.crtsh_enabled=False（或 passive=True 直接调用）时不查询。
候选上限 config.subdomain_max_candidates（默认 600），防 CT 日志爆量。
"""
import random
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from core.scanner import BaseScanner
from core.colors import log
from core import asset_discovery

DEFAULT_SUBS = [
    "www", "mail", "ftp", "admin", "webmail", "smtp", "pop", "ns1", "ns2",
    "test", "dev", "staging", "api", "app", "portal", "vpn", "m", "mobile",
    "blog", "shop", "store", "cdn", "static", "img", "assets", "media",
    "docs", "help", "support", "status", "dashboard", "panel", "cpanel",
    "git", "gitlab", "jenkins", "ci", "jira", "wiki", "demo", "beta",
    "internal", "intranet", "corp", "office", "remote", "gateway", "proxy",
    "db", "database", "mysql", "redis", "cache", "backup", "old", "new",
    "secure", "login", "auth", "sso", "oauth", "id", "account", "user",
    "monitor", "grafana", "kibana", "prometheus", "es", "elastic", "solr",
    # A组扩充：环境/地域/业务/基础设施常见前缀
    "prod", "production", "pre", "preprod", "uat", "qa", "stage", "sandbox",
    "lab", "labs", "preview", "canary", "gray", "grey", "release", "build",
    "deploy", "ops", "devops", "sre", "infra", "platform", "cloud", "k8s",
    "docker", "registry", "repo", "svn", "nexus", "artifactory", "sonar",
    "sonarqube", "argocd", "rancher", "consul", "vault", "etcd", "mq",
    "kafka", "rabbit", "rabbitmq", "zookeeper", "hadoop", "spark", "flink",
    "data", "analytics", "bi", "report", "reports", "search", "sso2",
    "passport", "identity", "iam", "rbac", "pay", "payment", "checkout",
    "order", "orders", "cart", "crm", "erp", "oa", "hr", "finance",
    "billing", "invoice", "ticket", "tickets", "service", "services",
    "open", "openapi", "developer", "developers", "partner", "partners",
    "vendor", "supplier", "client", "clients", "customer", "member",
    "members", "vip", "www2", "web", "web2", "site", "home", "index",
    "en", "cn", "zh", "us", "eu", "asia", "hk", "sg", "jp", "tw",
    "image", "images", "video", "file", "files", "download", "upload",
    "push", "notify", "sms", "email", "push2", "ws", "socket", "stream",
    "live", "chat", "im", "bbs", "forum", "news", "article", "cms",
    "admin2", "backend2", "manage2", "console", "control2", "ops2",
    "test2", "dev2", "api2", "app2", "m2", "wap", "h5", "mini",
    "wechat", "wx", "alipay", "sentry", "apm", "trace", "log", "logs",
    "elk", "zabbix", "nagios", "alert", "alertmanager", "node", "nodes",
    "master", "slave", "primary", "secondary", "cluster", "lb", "edge",
    "origin", "upstream", "waf", "firewall", "bastion", "jump", "ssh",
    "rdp", "citrix", "anyconnect", "sslvpn", "webvpn", "oa2", "mail2",
    "exchange", "outlook", "imap", "pop3", "mx", "mx1", "mx2", "autodiscover",
]


class SubdomainScanner(BaseScanner):
    name = "subdomain"
    passive = False

    def run(self):
        if getattr(self.config, "passive", False):
            log("SKIP", "被动模式：跳过子域名枚举（含 crt.sh 查询）")
            return
        domain = self.config.host()
        # 去掉可能的 www. 前缀，取主域
        base = domain[4:] if domain.startswith("www.") else domain
        if not base or base.replace(".", "").isdigit():
            log("INFO", "目标为 IP 或无有效域名，跳过子域名枚举")
            return

        candidates, sources = self._candidates(base)
        log("INFO", f"子域名枚举（{len(candidates)} 个候选 -> {base}，"
                    f"字典 {sources.get('dict', 0)} / crt.sh {sources.get('crtsh', 0)}）...")

        # 泛解析（wildcard DNS）会让任意随机子域都返回同一批 IP，
        # 不做剔除的话会产生「几十个假子域名」的系统性误报。
        wildcard = self._detect_wildcard(base)

        found = []
        wildcard_hits = 0
        with ThreadPoolExecutor(max_workers=min(50, max(1, self.threads * 4))) as ex:
            futs = {ex.submit(self._resolve, host): host for host in candidates}
            for fut in as_completed(futs):
                res = fut.result()
                if not res:
                    continue
                host, ips = res
                real = [ip for ip in ips if ip not in wildcard]
                if not real:
                    wildcard_hits += 1
                    continue
                found.append((host, real[0]))
                log("VULN", f"[子域名] {host} -> {real[0]}")

        if wildcard_hits:
            log("SKIP", f"  已过滤 {wildcard_hits} 个泛解析（wildcard DNS）结果")

        if found:
            listing = ", ".join(f"{h}({ip})" for h, ip in sorted(found))
            self.add("信息泄露", "INFO",
                     f"发现 {len(found)} 个存活子域名: {listing}",
                     evidence=(f"候选来源: 字典 {sources.get('dict', 0)} 个、"
                               f"crt.sh {sources.get('crtsh', 0)} 个"),
                     url=base, confidence="信息", tag=f"subdomain:{base}")
            # 存活子域登记为已发现资产；开启 --recursive-subdomains 时
            # 由 core.recursive 在本轮扫描后逐个作为新目标全流程扫描，
            # 未开启时仅作线索登记，不自动发起扫描。
            hosts = [h for h, _ip in sorted(found)]
            known = getattr(self.ctx.result, "discovered_subdomains", None)
            if known is not None:
                for host in hosts:
                    if host not in known:
                        known.append(host)
            for host in hosts:
                self.ctx.add_discovered_url(f"https://{host}/")
        else:
            log("INFO", "  未发现存活子域名")

    def _candidates(self, base):
        """合并字典候选与 crt.sh 候选，返回 (主机名列表, 来源计数)。

        crt.sh 失败/被禁用时静默降级为纯字典，不影响原有行为。
        """
        dict_hosts = asset_discovery.expand_candidates(base, self._load_words())
        crt_hosts = []
        if getattr(self.config, "crtsh_enabled", True):
            timeout = float(getattr(self.config, "crtsh_timeout", 15.0) or 15.0)
            crt_hosts = asset_discovery.fetch_crtsh(base, timeout=timeout)
            if crt_hosts:
                log("INFO", f"  crt.sh 证书透明日志返回 {len(crt_hosts)} 个主机名")
        cap = int(getattr(self.config, "subdomain_max_candidates", 600) or 600)
        merged, seen = [], set()
        # crt.sh 是真实签发记录，优先级高于字典猜测：先入列，字典补齐
        for host in list(crt_hosts) + dict_hosts:
            if host == base or host in seen:
                continue
            seen.add(host)
            merged.append(host)
            if cap > 0 and len(merged) >= cap:
                break
        sources = {"crtsh": sum(1 for h in merged if h in set(crt_hosts)),
                   "dict": sum(1 for h in merged if h not in set(crt_hosts))}
        return merged, sources

    def _detect_wildcard(self, base):
        """探测 *.base 是否泛解析；返回其解析到的 IP 集合。"""
        probe_ips = set()
        for _ in range(2):
            res = self._resolve(f"wvs{random.randrange(10**8, 10**9)}-{random.randrange(1000)}.{base}")
            if res:
                probe_ips.update(res[1])
        return probe_ips

    def _load_words(self):
        if self.config.subdomain_wordlist:
            try:
                with open(self.config.subdomain_wordlist, encoding="utf-8",
                          errors="ignore") as f:
                    return asset_discovery.clean_words(
                        [ln.strip() for ln in f])
            except OSError as e:
                log("WARN", f"子域名字典读取失败: {e}，使用内置字典")
        return DEFAULT_SUBS

    @staticmethod
    def _resolve(host):
        """解析 A/AAAA 记录，返回 (host, [ip, ...])；无记录返回 None。"""
        try:
            infos = socket.getaddrinfo(host, None)
        except (socket.gaierror, OSError):
            return None
        ips = []
        for info in infos:
            try:
                ip = info[4][0]
            except (IndexError, TypeError):
                continue
            if ip and ip not in ips:
                ips.append(ip)
        if not ips:
            return None
        return (host, ips)
