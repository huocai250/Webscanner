"""
攻击链编排（v13）：把分散的发现串成「一步到下一步」的利用链。

两条职责：
  1) pivot：根据前面的发现自动补跑后续模块（典型：端口扫描看到 6379 →
     调 Redis 模块做未授权与写入验证）；
  2) compose：扫描结束后按已确认的证据组装攻击链，写入结果的 chains 段，
     终端与 HTML/Markdown/JSON 报告都会展示。

Author: 火柴 | GitHub: huocai250
"""
from core.colors import log

# 链定义：名称 / 需要的类别（任一命中即触发）/ 步骤模板 / 定级
CHAIN_RULES = [
    {
        "name": "SQL 注入 → 数据提取",
        "need": [("SQL注入",)],
        "steps": ["布尔/报错/时间盲注确认注入点",
                  "UNION 探测列数并定位回显列",
                  "读取 version()/database()/user()",
                  "枚举 information_schema 库表",
                  "对目标表执行 SELECT 取数（--dump-limit 控制）"],
        "severity": "CRITICAL",
    },
    {
        "name": "LFI → 日志投毒 → RCE",
        "need": [("文件包含",)],
        "steps": ["确认文件包含参数可读任意路径",
                  "向 User-Agent 写入 PHP 代码落到 access.log",
                  "包含 /var/log/apache2/access.log 或 /proc/self/environ",
                  "PHP 代码执行，命令回显进入响应"],
        "severity": "CRITICAL",
    },
    {
        "name": "上传 → WebShell → 命令执行",
        "need": [("文件上传",)],
        "steps": ["识别 multipart 上传表单",
                  "尝试 .php/.phtml/.php.jpg 等 8 种扩展名",
                  "读回上传路径命中标记 wvs49ok",
                  "以 ?c=id 执行系统命令"],
        "severity": "CRITICAL",
    },
    {
        "name": "Redis 未授权 → 任意文件写",
        "need": [("Redis 未授权",)],
        "steps": ["PING/INFO 确认无认证",
                  "读取 CONFIG GET dir/dbfilename",
                  "SET + SAVE 写入证明文件",
                  "写 WebShell / SSH 公钥 / crontab 三选一",
                  "还原原始 dir 与 dbfilename"],
        "severity": "CRITICAL",
    },
    {
        "name": "MySQL 弱口令 → 文件读写",
        "need": [("MySQL 弱口令",)],
        "steps": ["握手 + 弱口令字典认证",
                  "读取 @@datadir/@@secure_file_priv",
                  "LOAD_FILE 读取 /etc/passwd",
                  "SELECT ... INTO OUTFILE 写 WebShell",
                  "枚举业务库表"],
        "severity": "CRITICAL",
    },
    {
        "name": "Tomcat 管理器 → WAR → RCE",
        "need": [("Tomcat 弱口令",)],
        "steps": ["GET /manager/html 判定管理器",
                  "弱口令 Basic 认证",
                  "内存生成 WAR 并 PUT /manager/text/deploy",
                  "GET /<path>/shell.jsp?c=id 取证"],
        "severity": "CRITICAL",
    },
    {
        "name": "JWT 破解 → 令牌伪造 → 越权",
        "need": [("JWT安全", "JWT 利用")],
        "steps": ["收集 Cookie/Header 中的 JWT",
                  "HS256 弱密钥字典爆破",
                  "重签 exp 与提权 claim",
                  "在 401/403 端点重放并观察 200"],
        "severity": "HIGH",
    },
    {
        "name": "XXE → 文件读取 / 带外",
        "need": [("XXE注入",)],
        "steps": ["注入内部实体确认解析",
                  "外部实体读取 /etc/passwd 或 win.ini",
                  "php://filter 读取源码",
                  "canary 可用时走 OOB DTD"],
        "severity": "CRITICAL",
    },
    {
        "name": "SSRF → 云元数据 / 内网",
        "need": [("SSRF",)],
        "steps": ["确认 URL 参数可控",
                  "读取 169.254.169.254 云元数据与 IAM 凭据",
                  "探测内网 10 个常用端口",
                  "gopher:// 打内网 Redis"],
        "severity": "CRITICAL",
    },
    {
        "name": "Jolokia / Solr / Nacos → 中间件接管",
        "need": [("Jolokia 未授权", "Solr 模板注入", "Nacos 未授权", "Nacos 弱口令")],
        "steps": ["枚举中间件管理端点",
                  "确认未授权/默认口令",
                  "调用 MBean、Velocity 模板或导出配置",
                  "取得命令执行或明文凭据"],
        "severity": "CRITICAL",
    },
    {
        "name": "Elasticsearch 未授权 → 数据面",
        "need": [("Elasticsearch 未授权",)],
        "steps": ["/_cat/indices 枚举索引",
                  "抽样 _search 读取文档",
                  "写入测试索引验证可写性"],
        "severity": "CRITICAL",
    },
]


def build_chains(result):
    """按已确认类别组装链，返回 [{name, severity, steps, evidence}]。

    v14: 发现的 category 已由 core.categories.normalize 归一化，
    规则里的 need 也要过一遍，否则 "SQL注入"/"SQL 注入" 这种差一个空格就会静默失效。
    """
    from core.categories import normalize
    cats = {}
    for f in result.findings:
        cats.setdefault(f.category, []).append(f)
    chains = []
    for rule in CHAIN_RULES:
        hits = [normalize(c) for group in rule["need"] for c in group
                if normalize(c) in cats]
        if not hits:
            continue
        items = [f for c in hits for f in cats[c]]
        top = max(items, key=lambda f: _sev_rank(f.severity))
        evidence = f"[{top.category}] {top.detail}"
        if top.url:
            evidence += f"\nURL: {top.url}"
        chains.append({
            "name": rule["name"],
            "severity": rule["severity"],
            "steps": rule["steps"],
            "evidence": evidence,
            "findings": len(items),
        })
    return chains


def _sev_rank(sev):
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(sev, 0)


def run_pivots(ctx, result):
    """根据已有发现自动补跑后续模块（当前：端口扫描 → Redis 二次验证）。"""
    if getattr(ctx.config, "passive", False):
        return                      # 被动模式不做任何二次主动验证
    if not ctx.config.exploit:
        return
    ports = [f for f in result.findings if f.category == "端口扫描"
             and any(p in f.url for p in (":6379", ":6380"))]
    already = any(f.category == "Redis 未授权" for f in result.findings)
    if not ports or already:
        return
    targets = []
    for f in ports:
        host_port = f.url.split("//")[-1]
        if host_port not in targets:
            targets.append(host_port)
    if not targets:
        return
    from modules.redis_exploit import RedisExploitScanner
    old = getattr(ctx.config, "redis_target", None)
    try:
        ctx.config.redis_target = targets
        log("INFO", f"攻击链 pivot：端口扫描发现 Redis → 对 {', '.join(targets)} 二次验证")
        RedisExploitScanner(ctx).run()
    except Exception as e:                       # noqa: BLE001
        log("WARN", f"Redis pivot 失败: {e}")
    finally:
        ctx.config.redis_target = old
