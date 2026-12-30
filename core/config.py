"""
集中式扫描配置
Author: 火柴 | GitHub: huocai250
v4.0 新增：统一用 dataclass 管理所有选项，替代到处传递的 **kwargs
"""
import math
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse, urlunparse

from core.version import DEFAULT_CANARY

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)

# 随机 User-Agent 池（--random-agent 时使用）
USER_AGENTS = [
    DEFAULT_UA,
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
]


_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")
_DEFAULT_PORTS = {"http": 80, "https": 443}


def normalize_url(raw, default_scheme: str = "http") -> str:
    """把用户给的目标/URL 归一化成带 scheme 的绝对 URL。

    - 裸域名 ``example.com`` / ``example.com:8080/x`` -> ``http://...``
      （此前 urlparse 把它当 path，host 为空、in_scope 恒 False）；
    - 大写 scheme ``HTTP://EXAMPLE.COM/X`` -> ``http://example.com/X``
      （此前 startswith 大小写敏感，会拼成 ``http://HTTP://...``）；
    - 协议相对 ``//example.com/x`` -> ``http://example.com/x``；
    - scheme/host 统一小写、host 去尾点，path/query 大小写原样保留。
    """
    t = str(raw or "").strip()
    if not t:
        return ""
    if t.startswith("//"):
        t = f"{default_scheme}:{t}"
    elif not _SCHEME_RE.match(t):
        t = f"{default_scheme}://{t}"
    p = urlparse(t)
    scheme = (p.scheme or default_scheme).lower()
    host = (p.hostname or "").lower().rstrip(".")
    if not host:
        return urlunparse((scheme, p.netloc, p.path, p.params, p.query,
                           p.fragment))
    # 重建 netloc：保留 userinfo 与显式端口，只归一化 host 部分
    auth, at, hostport = p.netloc.rpartition("@")
    auth = auth + at if at else ""
    if hostport.startswith("["):            # IPv6 字面量
        suffix = hostport[hostport.find("]") + 1:] if "]" in hostport else ""
        netloc = f"{auth}[{host}]{suffix}"
    else:
        _, colon, port = hostport.partition(":")
        netloc = f"{auth}{host}{colon}{port}"
    return urlunparse((scheme, netloc, p.path, p.params, p.query, p.fragment))


def _explicit_port(parsed):
    """URL 里显式写的端口（非法端口返回 -1，表示必然不匹配）。"""
    try:
        return parsed.port
    except ValueError:
        return -1


def _effective_port(parsed):
    """显式端口，或 scheme 默认端口（http=80/https=443）。"""
    port = _explicit_port(parsed)
    if port is not None:
        return port
    return _DEFAULT_PORTS.get((parsed.scheme or "").lower())


def _parse_scope_entry(entry):
    """解析一条 scope：``example.com`` / ``*.example.com:8080`` /
    ``https://example.com:8443`` -> (host 后缀, 显式端口或 None)。"""
    s = str(entry or "").strip()
    if not s:
        return "", None
    if "://" in s or s.startswith("//"):
        p = urlparse(normalize_url(s))
        return (p.hostname or "").lower().rstrip("."), _explicit_port(p)
    s = s.split("/")[0]                       # 去掉误写的路径部分
    while s.startswith("*.") or s.startswith("."):
        s = s[2:] if s.startswith("*.") else s[1:]
    if s.startswith("[") and "]" in s:        # [::1]:8080
        host, _, rest = s[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
        return host.lower(), (int(port) if port.isdigit() else None)
    host, colon, port = s.rpartition(":")
    if colon and port.isdigit():
        return host.lower().rstrip("."), int(port)
    return s.lower().rstrip("."), None


@dataclass
class ScanConfig:
    target: str

    # 网络行为
    timeout: float = 10.0
    threads: int = 10
    retries: int = 2
    verify_ssl: bool = False
    proxy: str | None = None
    # 功能 11 代理池：多代理轮换（core/proxy_pool.py）。任一非空即启用，
    # 请求层逐请求取代理；池中无可用代理时失败关闭，不退回直连。
    proxy_pool: list = field(default_factory=list)   # 代理 URL 列表
    proxy_file: str | None = None                    # 每行一个代理的文件
    proxy_strategy: str = "round_robin"              # round_robin/random/least_used
    proxy_max_failures: int = 3                      # 连续失败达此数进冷却
    proxy_cooldown: float = 60.0                     # 冷却秒数
    proxy_health_check: bool = False                 # 扫描前探活一轮
    proxy_health_url: str | None = None              # 探活 URL（空用默认）
    user_agent: str = DEFAULT_UA
    random_agent: bool = False
    cookies: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)

    # 频率控制（负责任扫描）
    delay: float = 0.0          # 每个请求后的固定延迟（秒）
    jitter: float = 0.0         # 附加 0..jitter 的随机抖动（秒）
    rate: float = 0.0           # 全局最大请求数/秒（0 = 不限制）

    # 爬虫
    crawl: bool = True
    max_urls: int = 100
    max_requests: int = 0        # 请求总预算（0=不限制），用于控制扫描开销
    max_depth: int = 2

    # 作用域（安全护栏）：允许扫描的主机后缀列表，为空则默认锁定目标主机
    scope: list[str] = field(default_factory=list)

    # 模式
    passive: bool = False       # 被动模式：只做非侵入式检测

    # 字典
    wordlist_file: str | None = None
    subdomain_wordlist: str | None = None

    # OOB 探测用的 canary 域名（Log4Shell / SSRF / XXE 带外确认）
    # 需替换为你控制的 collaborator 域名后，越界回连才可被观测到；
    # 保持占位符时，依赖回连的检测会被自动跳过（避免「发了等于没发」的假动作）。
    canary: str = DEFAULT_CANARY

    # 插件目录（热加载自定义模块）
    plugins_dir: str | None = None

    # 额外模板目录（在内置 templates/ 之外追加 YAML 签名）
    templates_dir: str | None = None

    # ---- v12: PoC 自动化验证 ----
    poc_dirs: list = field(default_factory=list)   # 额外 PoC 模板目录（可多个）
    poc_ids: list = field(default_factory=list)    # 指定 PoC id 或 tag
    poc_tags: list = field(default_factory=list)   # 按 tag 筛选
    poc_severity: list = field(default_factory=list)  # 按 severity 筛选
    poc_all: bool = False                          # 全库扫描（默认仅指纹匹配+内置集）
    poc_only: bool = False                         # 只运行 PoC 模块
    list_pocs: bool = False                        # 仅列出 PoC 库清单
    # 优化项 2：模板按指纹预筛选（core/poc_prefilter.py），默认关，
    # 开启后指纹命中优先、通用保留、明确不匹配的按 mode 处理
    poc_prefilter: bool = False                    # 是否启用指纹预筛选
    poc_prefilter_mode: str = "strict"             # strict/prioritize

    # 输出
    json_out: str | None = None
    html_out: str | None = None
    md_out: str | None = None
    csv_out: str | None = None
    log_out: str | None = None
    auto_report: bool = False   # v4: 默认不再自动保存，需显式开启

    # 利用级能力（v12.2 起默认开启；--no-exploit 回到纯检测）
    #   exploit=True 时：XXE 读文件/OOB、SSRF 云元数据与内网探测、SQLi UNION 取数、
    #   JWT 密钥爆破与伪造、命令注入执行自定义命令、文件上传 WebShell 验证。
    exploit: bool = True
    exploit_cmd: str = "id"          # 在确认命令注入后执行的验证命令
    jwt_wordlist: str | None = None  # HS256 爆破字典；为空时用内置常用密钥表
    dump_limit: int = 20             # SQL 取数的行数上限
    upload_probe_only: bool = False  # True 时不写入任何文件，只做表单能力识别

    # ---- 服务级利用（v13）----
    redis_target: list = field(default_factory=list)   # ["host:port", ...]
    redis_webroot: str | None = None                   # Web 根目录（写 WebShell 用）
    redis_ssh_key: str | None = None                   # 公钥文件（写 authorized_keys）
    redis_cron: str | None = None                      # 写计划任务的命令
    mysql_target: str | None = None                    # "host:port"
    mysql_users: list = field(default_factory=list)    # 覆盖默认用户表
    mysql_passwords: list = field(default_factory=list)  # 覆盖默认口令表
    mysql_webroot: str | None = None                   # INTO OUTFILE 的 Web 根目录
    jolokia_agent: str | None = None                   # jvmtiAgentLoad 的 agent jar 路径

    # ---- 其它（v13）----
    session_out: str | None = None      # 战利品（凭据/令牌/文件/Shell）导出 JSON
    input_request: str | None = None    # 原始 HTTP 请求文件（Burp 抓包）
    parallel: bool = False              # 被动模块并行执行
    chains: bool = True                 # 是否组装攻击链

    # ---- v14 ----
    auth_a: str | None = None           # 账号 A 的 Cookie/Header（"k=v; k2=v2" 或 "Header: v"）
    auth_b: str | None = None           # 账号 B，用于越权对比
    login_url: str | None = None        # 表单登录地址（自动维持登录态）
    login_data: str | None = None       # 登录表单体："user={u}&pass={p}"
    login_user: str | None = None
    login_pass: str | None = None
    login_token_regex: str | None = None  # 从登录响应提取 token 的正则（第 1 组）
    oob_server: str | None = None       # interactsh 兼容服务端，如 http://127.0.0.1:8088
    oob_listen: str | None = None       # 本地信标监听地址，如 0.0.0.0:5353（内网自测）
    render: bool = False                # Playwright 渲染爬虫（需 pip install playwright）
    db_path: str | None = None          # SQLite 结果库路径
    resume: str | None = None           # 续跑指定 scan_id
    diff_scan: str | None = None        # 与指定 scan_id 对比（新增/已修复）
    sarif_out: str | None = None        # SARIF 导出路径
    pdf_out: str | None = None          # PDF 报告导出路径（零依赖）
    report_title: str | None = None     # 报告模板：自定义标题（HTML/PDF）
    report_org: str | None = None       # 报告模板：机构名（HTML/PDF）
    redact: bool = False                # 默认不脱敏；--redact 才抹凭据/个人数据
    reuse_ports: str = "22,3306,6379,5432,8080,9200"  # 凭据复用目标端口
    # ---- A 组：资产发现 / 目录分级 ----
    crtsh_enabled: bool = True          # crt.sh 证书透明日志查询（子域名）
    crtsh_timeout: float = 15.0         # crt.sh 查询超时秒数
    subdomain_max_candidates: int = 600  # 子域名候选上限（防 CT 日志爆量）
    recursive_subdomains: bool = False  # 存活子域自动递归扫描（--recursive-subdomains）
    recursive_depth: int = 1            # 递归层数（1=只扫一层子域）
    recursive_max_targets: int = 50     # 递归子目标总数上限（防爆）
    port_spec: str | None = None        # 自定义端口，如 "22,80,8000-8010"
    dirbust_level: str = "standard"     # 目录字典分级 quick/standard/deep
    dirbust_depth: int = 2              # 目录递归总层数（<=1 不递归）
    dirbust_max_requests: int = 1500    # 目录枚举总请求上限
    # ---- C 组：断点续扫 / 增量 / 误报 ----
    checkpoint_db: str | None = None    # 任务状态库（启用断点续扫）
    checkpoint_id: str | None = None    # 续扫的检查点 scan_id
    incremental_db: str | None = None   # 页面指纹库（启用增量扫描）
    incremental_near: int | None = None  # simhash 距离 <=N 视为未变
    fp_db: str | None = None            # 误报规则库（扫描后套用降级/抑制）
    no_fp: bool = False                 # True=不套用误报库（默认套用默认库，存在时）
    # ---- 防御侧16项：请求层/超时治理（默认与 scanner getattr 一致） ----
    max_response_bytes: int = 5 * 1024 * 1024  # 响应体上限（0=不限），截断标注不完整
    request_deadline: float = 0         # 单请求总截止秒（0=timeout*3）
    retry_non_idempotent: bool = False  # POST/PATCH 默认不重试（防重复提交）
    module_timeout: float = 0           # 单模块软超时秒（0=不限）
    map_task_timeout: float = 0         # map 单任务软超时秒（0=不限）
    block_circuit_threshold: int = 20   # 连续403/429熔断阈值（0=关）
    # ---- D/E 组：报告语言 / 交付 / Burp / 监控 / Webhook / YAML 规则 ----
    report_lang: str = "zh"             # 报告语言 zh/en（默认中文不变）
    delivery_out: str | None = None     # 交付包 zip 路径
    burp_import: str | None = None      # Burp XML 导入（流量种子+问题并入）
    burp_export: str | None = None      # Burp issues XML 导出路径
    webhook_url: str | None = None      # 扫描完成/新增发现通知 URL
    webhook_channel: str = "generic"    # dingtalk/feishu/wecom/generic
    webhook_secret: str | None = None   # 钉钉/飞书签名密钥
    monitor_interval: str | None = None  # 持续监控间隔，如 300/5m/1h
    monitor_state: str | None = None    # 监控基线状态 JSON 路径
    monitor_runs: int | None = None     # 监控轮数上限（空=持续到 Ctrl-C）
    yaml_rules_dir: str | None = None   # 自定义 YAML 规则目录/文件（""=禁用）
    # ---- B 组：API 规范导入 / 字典 / 走私时序 ----
    api_spec_file: str | None = None   # 导入的 OpenAPI/Swagger 规范文件（JSON/YAML）
    api_spec_url: str | None = None    # 导入的规范 URL（仅作用域内才拉取）
    api_param_max: int = 0             # 逐接口测参请求上限（0=模块默认 60）
    dict_dir: str | None = None        # 字典目录（utils.dict_manager 管理）
    smuggle_wait: float = 0.0          # 走私探针单条等待上限秒（0=默认 6）
    smuggle_threshold: float = 0.0     # 走私时序延迟阈值秒（0=默认 2）
    proxy_workers: int = 3              # 分布式 worker 并发
    broker: str | None = None           # 分布式队列，如 redis://127.0.0.1:6379/0
    worker: bool = False                # 以 worker 模式消费队列
    enqueue_targets: str | None = None  # 把目标文件投递到队列后退出

    # v14.1：去掉硬编码上限
    parallel_workers: int = 6           # --parallel 时同时跑的模块数
    max_combos: int = 500               # 单模板 payload 组合上限，0 = 不限制
    max_endpoints: int = 120            # API 规范/上传候选端点上限
    webroots: list = field(default_factory=list)  # 额外 Web 根目录（写 shell 用）

    # 跳过模块（模块 name 集合）
    skip: set = field(default_factory=set)

    # v14.2：降噪与取证
    min_severity: str = "medium"      # low/medium/high/critical：低于该等级的发现直接丢弃
    capture_http: bool = True         # 记录命中请求/响应的原始报文
    max_evidence: int = 400           # 报文缓冲条数

    def host(self) -> str:
        return urlparse(self.normalized_target()).hostname or ""

    def normalized_target(self) -> str:
        return normalize_url(self.target)

    def _port_allowed(self, eff_port, extra_ports=None) -> bool:
        """端口是否在作用域内（与 host 判定分开，见 in_scope）。

        - extra_ports：调用方显式声明的服务端口（docker 2375/k8s 6443/
          ports 探测等「本职就是探其它端口」的模块），命中即放行；
        - 目标显式写了端口（http://h:8080）：只允许该端口；
        - 目标没写端口：只允许 http/https 默认端口 80/443（同主机
          http->https 跳转不误杀，但 :2375 之类不顺带放行）。
        """
        if extra_ports and eff_port in {int(p) for p in extra_ports}:
            return True
        target_port = _explicit_port(urlparse(self.normalized_target()))
        if target_port is not None:
            return eff_port == target_port
        return eff_port in (80, 443)

    def in_scope(self, url: str, extra_ports=None) -> bool:
        """判断某 URL 是否在允许的作用域内（默认严格锁定目标主机本身）。

        未显式配置 scope 时只允许目标主机（host 完全相同），不会顺带把
        *.target 的子域也拉进来 —— 扫描器自作主张扩大范围属于越界。
        需要覆盖子域时，显式指定 --scope example.com 或 --scope *.example.com。

        端口同样参与判定（此前只比 host，目标 :8080 时同主机 :2375
        也会被当成作用域内直接请求）：规则见 _port_allowed；scope 条目
        可写 ``example.com:8080`` 把该后缀的允许端口钉死为 8080，
        不写端口则沿用目标端口规则（scope 只放宽主机，不放宽端口）。
        extra_ports 供 docker/k8s/ports 等服务级模块显式声明其本职端口。
        """
        p = urlparse(normalize_url(url))
        if (p.scheme or "").lower() not in _DEFAULT_PORTS:
            return False
        host = (p.hostname or "").lower().rstrip(".")
        if not host:
            return False
        eff_port = _effective_port(p)
        if eff_port is None or eff_port < 0:
            return False
        if not self.scope:
            return (host == self.host().lower().rstrip(".")
                    and self._port_allowed(eff_port, extra_ports))
        for entry in self.scope:
            suffix, entry_port = _parse_scope_entry(entry)
            if not suffix:
                continue
            if not (host == suffix or host.endswith("." + suffix)):
                continue
            if entry_port is not None:
                if eff_port == entry_port or (
                        extra_ports and eff_port in {int(x) for x in extra_ports}):
                    return True
                continue
            if self._port_allowed(eff_port, extra_ports):
                return True
        return False


# ---- 参数校验（第四批 16）-------------------------------------------
# 此前 CLI/配置文件只做类型转换：--timeout -5、--delay -1、--rate -10、
# --max-urls -3、--concurrency 100000 都照单全收，轻则行为怪异
# （负延迟/负超时让请求层直接抛错或忙等）。入口处统一校验，
# 越界直接报错停扫，不静默钳制（threads 例外：用户要求无上限，
# 只校验 >=1 的整数，开多少线程由用户自己负责）——
# 用户写错了就该知道，而不是扫出一个和预期完全不同的结果。
# 仅模块级/分布式并发上限，与 -t/--threads 无关（threads 无上限）
MAX_THREADS = 256
MAX_CONCURRENCY = 64

# 字段 -> (下限, 上限, 下限是否开区间, 说明)；上限 None = 无上限（threads）；
# 0 表示不限制的字段下限为 0
_NUMERIC_RULES = {
    "timeout": (0.0, 600.0, True, "请求超时秒数"),
    "threads": (1, None, False, "并发线程数（无上限）"),
    "retries": (0, 10, False, "失败重试次数"),
    "delay": (0.0, 60.0, False, "每请求延迟秒数"),
    "jitter": (0.0, 60.0, False, "随机抖动秒数"),
    "rate": (0.0, 10000.0, False, "全局最大请求数/秒（0=不限）"),
    "max_urls": (1, 1000000, False, "最多爬取页面数"),
    "max_depth": (0, 20, False, "爬取深度"),
    "max_requests": (0, 10000000, False, "请求总预算（0=不限）"),
    "max_combos": (0, 1000000, False, "单模板 payload 组合上限（0=不限）"),
    "max_endpoints": (1, 100000, False, "端点候选上限"),
    "dump_limit": (1, 10000, False, "SQLi 取数行数上限"),
    "parallel_workers": (1, MAX_THREADS, False, "模块级并发数"),
    "proxy_workers": (1, MAX_THREADS, False, "分布式 worker 并发"),
    "max_evidence": (20, 100000, False, "报文缓冲条数"),
    "crtsh_timeout": (0.0, 600.0, True, "crt.sh 查询超时秒数"),
    "subdomain_max_candidates": (1, 100000, False, "子域名候选上限"),
    "recursive_depth": (1, 5, False, "子域递归层数"),
    "recursive_max_targets": (1, 10000, False, "子域递归子目标上限"),
    "dirbust_depth": (0, 10, False, "目录递归总层数"),
    "dirbust_max_requests": (1, 1000000, False, "目录枚举请求上限"),
    "incremental_near": (0, 64, False, "增量 simhash 近重复阈值"),
    "api_param_max": (0, 100000, False, "API 逐接口测参请求上限（0=默认）"),
    "smuggle_wait": (0.0, 600.0, False, "走私探针等待上限秒（0=默认）"),
    "smuggle_threshold": (0.0, 600.0, False, "走私时序阈值秒（0=默认）"),
    "proxy_max_failures": (0, 1000, False, "代理连续失败冷却阈值"),
    "proxy_cooldown": (0.0, 86400.0, False, "代理冷却秒数"),
    "monitor_runs": (1, 100000, False, "监控轮数上限"),
    "max_response_bytes": (0, 1073741824, False, "响应体上限字节（0=不限）"),
    "request_deadline": (0.0, 3600.0, False, "单请求总截止秒（0=timeout*3）"),
    "module_timeout": (0.0, 86400.0, False, "单模块软超时秒（0=不限）"),
    "map_task_timeout": (0.0, 86400.0, False, "map单任务软超时秒（0=不限）"),
    "block_circuit_threshold": (0, 100000, False, "连续403/429熔断阈值（0=关）"),
}
_INT_FIELDS = frozenset(
    k for k, (lo, _hi, _open, _desc) in _NUMERIC_RULES.items()
    if isinstance(lo, int))


class ConfigError(ValueError):
    """参数越界/未知模块名等配置错误（入口处报错停扫）。"""


def validate_numeric(name: str, value) -> None:
    """校验单个数值参数，越界/非有限抛 ConfigError。"""
    rule = _NUMERIC_RULES.get(name)
    if rule is None:
        return
    lo, hi, lo_open, desc = rule
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"参数 {name}（{desc}）需要数字，实际为 {value!r}")
    if isinstance(value, float) and not math.isfinite(value):
        raise ConfigError(f"参数 {name}（{desc}）不能是 {value}（非有限数）")
    if name in _INT_FIELDS and int(value) != value:
        raise ConfigError(f"参数 {name}（{desc}）需要整数，实际为 {value!r}")
    if (value <= lo if lo_open else value < lo) or (hi is not None and value > hi):
        bound = (f"({lo}, ∞)" if lo_open else f"[{lo}, ∞)") if hi is None else \
            (f"({lo}, {hi}]" if lo_open else f"[{lo}, {hi}]")
        raise ConfigError(
            f"参数 {name}（{desc}）超出合法范围 {bound}，实际为 {value!r}")


def validate_config(cfg) -> None:
    """校验 ScanConfig 的全部数值字段（CLI/配置文件/GUI 共用）。"""
    for name in _NUMERIC_RULES:
        value = getattr(cfg, name, None)
        if value is not None:
            validate_numeric(name, value)


def validate_concurrency(value) -> int:
    """批量并发目标数校验（--concurrency），返回合法 int。"""
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or int(value) != value:
        raise ConfigError(f"参数 concurrency 需要整数，实际为 {value!r}")
    if not 1 <= int(value) <= MAX_CONCURRENCY:
        raise ConfigError(
            f"参数 concurrency 超出合法范围 [1, {MAX_CONCURRENCY}]，"
            f"实际为 {value!r}（极大并发会拖垮本机与目标）")
    return int(value)


def validate_skip_names(skip, known) -> None:
    """--skip 写错模块名必须报错（此前静默失效，想跳过的照样跑）。

    known 为合法模块名集合（含插件）；报错时给出最接近的候选。
    """
    unknown = sorted({str(s).strip().lower() for s in (skip or set())}
                     - {str(k).lower() for k in known})
    if not unknown:
        return
    import difflib
    hints = []
    for name in unknown:
        close = difflib.get_close_matches(name, sorted(known), n=1)
        hints.append(f"{name}（是否想写 {close[0]}？）" if close else name)
    raise ConfigError(
        f"--skip 含未知模块名: {', '.join(hints)}"
        f"（合法模块: {', '.join(sorted(known))}）")
