"""
集中式扫描配置
Author: 火柴 | GitHub: huocai250
v4.0 新增：统一用 dataclass 管理所有选项，替代到处传递的 **kwargs
"""
from dataclasses import dataclass, field
from urllib.parse import urlparse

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


@dataclass
class ScanConfig:
    target: str

    # 网络行为
    timeout: float = 10.0
    threads: int = 10
    retries: int = 2
    verify_ssl: bool = False
    proxy: str | None = None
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
    redact: bool = True                 # 报告中的凭据/个人数据统一脱敏
    reuse_ports: str = "22,3306,6379,5432,8080,9200"  # 凭据复用目标端口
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
        return urlparse(self.target).hostname or ""

    def normalized_target(self) -> str:
        t = self.target
        if not t.startswith(("http://", "https://")):
            t = "http://" + t
        return t

    def in_scope(self, url: str) -> bool:
        """判断某 URL 是否在允许的作用域内（默认严格锁定目标主机本身）。

        未显式配置 scope 时只允许目标主机（host 完全相同），不会顺带把
        *.target 的子域也拉进来 —— 扫描器自作主张扩大范围属于越界。
        需要覆盖子域时，显式指定 --scope example.com 或 --scope *.example.com。
        """
        host = (urlparse(url).hostname or "").lower().rstrip(".")
        if not host:
            return False
        if not self.scope:
            return host == self.host().lower().rstrip(".")
        for suffix in self.scope:
            s = str(suffix).strip().lower().rstrip(".")
            if not s:
                continue
            while s.startswith("*.") or s.startswith("."):
                s = s[2:] if s.startswith("*.") else s[1:]
            if not s:
                continue
            if host == s or host.endswith("." + s):
                return True
        return False
