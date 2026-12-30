"""CLI 参数定义（从 main.py 拆分，行为不变）。"""
import argparse
import re

from core.version import __tool_version__
from core.config import (ConfigError, validate_concurrency,
                         validate_numeric)
from core.engine import DISPLAY


def _split(text: str) -> list[str]:
    """把 "a,b c" 拆成 ["a","b","c"]（兼容中文逗号）。"""
    return [p for p in re.split(r"[,，\s]+", text.strip()) if p]


def _num_type(field, typ):
    """argparse 数值类型：转换 + 范围校验，越界直接报错退出（码 2）。

    此前 --timeout -5 / --delay -1 / --rate -10 / --max-urls -3
    都照单全收进配置，扫描行为怪异还不自知。
    """
    def parse(raw):
        try:
            val = typ(raw)
        except (TypeError, ValueError):
            raise argparse.ArgumentTypeError(
                f"参数 {field} 需要数字，实际为 {raw!r}") from None
        try:
            validate_numeric(field, val)
        except ConfigError as e:
            raise argparse.ArgumentTypeError(str(e)) from None
        return val
    return parse


def _concurrency_type(raw):
    try:
        return validate_concurrency(int(raw))
    except (TypeError, ValueError) as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def _port_type(raw):
    try:
        port = int(raw)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(
            f"端口需要整数，实际为 {raw!r}") from None
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(
            f"端口超出合法范围 [1, 65535]，实际为 {raw!r}")
    return port


def parse_args():
    p = argparse.ArgumentParser(
        prog="webscanner",
        description=f"{__tool_version__} — 仅供授权渗透测试使用",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    p.add_argument("target", nargs="?", help="目标 URL，例如 https://example.com")
    p.add_argument("-V", "--version", action="version", version=__tool_version__,
                   help="显示版本号并退出")

    net = p.add_argument_group("网络")
    net.add_argument("-t", "--threads", type=_num_type("threads", int),
                    help="并发线程数（默认 10，无上限）")
    net.add_argument("--timeout", type=_num_type("timeout", float), help="请求超时秒数（默认 10）")
    net.add_argument("--retries", type=_num_type("retries", int), help="失败重试次数（默认 2）")
    net.add_argument("--cookie", help="Cookie 字符串: key=val;key2=val2")
    net.add_argument("--header", action="append", default=[], metavar="K:V",
                     help="自定义请求头，可多次")
    net.add_argument("--proxy", help="代理地址，如 http://127.0.0.1:8080")
    net.add_argument("--random-agent", action="store_true", help="每请求随机 UA")
    net.add_argument("--verify-ssl", action="store_true", help="校验 TLS 证书")

    rate = p.add_argument_group("频率控制（负责任扫描）")
    rate.add_argument("--delay", type=_num_type("delay", float), help="每请求延迟秒数")
    rate.add_argument("--jitter", type=_num_type("jitter", float), help="附加随机抖动秒数")
    rate.add_argument("--rate", type=_num_type("rate", float), help="全局最大请求数/秒（0=不限）")

    crawl = p.add_argument_group("爬虫")
    crawl.add_argument("--no-crawl", action="store_true", help="禁用爬虫")
    crawl.add_argument("--max-urls", type=_num_type("max_urls", int), help="最多爬取页面数（默认 100）")
    crawl.add_argument("--max-depth", type=_num_type("max_depth", int), help="爬取深度（默认 2）")
    crawl.add_argument("--max-requests", type=_num_type("max_requests", int), metavar="N",
                       help="请求总预算上限（0=不限制），控制扫描开销")
    crawl.add_argument("--max-response-bytes", type=_num_type("max_response_bytes", int), metavar="N",
                       help="响应体上限字节（默认5MB，0=不限），截断标注证据不完整")
    crawl.add_argument("--request-deadline", type=_num_type("request_deadline", float), metavar="S",
                       help="单请求总截止秒（0=timeout*3）")
    crawl.add_argument("--retry-non-idempotent", action="store_true",
                       help="POST/PATCH 也重试（默认不重试，防重复提交）")
    crawl.add_argument("--module-timeout", type=_num_type("module_timeout", float), metavar="S",
                       help="单模块软超时秒（0=不限，超时放弃等待并标注覆盖不完整）")
    crawl.add_argument("--block-circuit-threshold", type=_num_type("block_circuit_threshold", int), metavar="N",
                       help="连续403/429熔断阈值（默认20，0=关）")

    scope = p.add_argument_group("作用域与模式")
    scope.add_argument("--scope", action="append", default=[], metavar="HOST",
                       help="允许扫描的主机(后缀)，可多次，可写 host:port 钉死端口；默认锁定目标主机与端口")
    scope.add_argument("--passive", action="store_true", help="被动模式（非侵入式）")
    scope.add_argument("--canary", help="带外探测 canary 域名（Log4Shell/SSRF）")
    scope.add_argument("--wordlist", help="自定义目录字典")
    scope.add_argument("--subdomain-wordlist", help="自定义子域名字典")
    scope.add_argument("--plugins", metavar="DIR", help="插件目录（热加载自定义模块）")
    scope.add_argument("--templates", metavar="DIR", help="额外 YAML 模板目录（追加签名规则）")

    poc = p.add_argument_group("PoC 自动化验证（v12）")
    poc.add_argument("--pocs", action="append", default=[], metavar="DIR",
                     help="额外 PoC 模板目录（nuclei 兼容 YAML），可多次")
    poc.add_argument("--poc", action="append", default=[], metavar="ID|TAG",
                     help="只运行指定 PoC id 或 tag，可多次/逗号分隔")
    poc.add_argument("--poc-tags", action="append", default=[], metavar="TAGS",
                     help="按标签筛选 PoC（如 cve,rce,panel），可多次")
    poc.add_argument("--poc-severity", action="append", default=[], metavar="SEV",
                     help="按严重级筛选 PoC（critical,high,medium,low,info）")
    poc.add_argument("--poc-all", action="store_true",
                     help="执行全部 PoC 模板（默认仅内置应急集+指纹匹配）")
    poc.add_argument("--poc-prefilter", nargs="?", const="strict",
                     choices=["strict", "prioritize"],
                     help="按指纹预筛选 PoC 模板提速（strict=跳过明确不匹配，"
                          "prioritize=只排序不跳过；无指纹不误杀）")
    poc.add_argument("--headless", action="store_true",
                     help="用 Playwright 执行 pocs/unsupported 的 headless 模板"
                          "（可选依赖，未装则提示跳过；passive 下不执行）")
    poc.add_argument("--poc-only", action="store_true",
                     help="只执行 PoC 扫描，跳过其它模块")
    poc.add_argument("--list-pocs", action="store_true",
                     help="列出 PoC 模板库清单后退出")
    poc.add_argument("--update-pocs", action="store_true",
                     help="增量更新 PoC 模板库（拉取 nuclei-templates 同步到 "
                          "pocs/nuclei/ 并重建索引后退出，需联网；"
                          "本地源/预演见 tools/update_pocs.py）")

    out = p.add_argument_group("输出")
    out.add_argument("-o", "--output", help="JSON 报告")
    out.add_argument("--html", help="HTML 报告")
    out.add_argument("--md", help="Markdown 报告")
    out.add_argument("--csv", help="CSV 报告")
    out.add_argument("--pdf", help="PDF 报告（零依赖，中文可直接打开）")
    out.add_argument("--report-title", metavar="TITLE",
                     help="报告模板：自定义标题（HTML/PDF）")
    out.add_argument("--report-org", metavar="ORG",
                     help="报告模板：机构名（HTML/PDF 封面/页眉）")
    out.add_argument("--log", help="日志文件")
    out.add_argument("--auto-report", action="store_true", help="未指定输出时自动存 HTML")
    out.add_argument("-q", "--quiet", action="store_true", help="静默（仅漏洞/警告）")
    out.add_argument("--no-color", action="store_true", help="关闭彩色输出")

    ctl = p.add_argument_group("模块控制")
    ctl.add_argument("--skip", action="append", default=[], metavar="MODULE",
                     help=f"跳过模块，可多次: {', '.join(DISPLAY)}")
    ctl.add_argument("--fast", action="store_true",
                     help="快速模式（跳过端口/目录/LFI/子域名/Log4Shell）")
    ctl.add_argument("--no-exploit", dest="exploit", action="store_false",
                     help="关闭利用级能力（XXE 读文件/SSRF 元数据/SQLi 取数/"
                          "JWT 爆破/命令执行/上传验证）")
    ctl.add_argument("--webroot", action="append", metavar="DIR",
                     help="可写 Web 根目录（可重复；Redis/MySQL 写 shell 用）")
    ctl.add_argument("--parallel-workers", type=_num_type("parallel_workers", int), metavar="N",
                     help="--parallel 时同时运行的模块数（默认 6）")
    ctl.add_argument("--max-combos", type=_num_type("max_combos", int), metavar="N",
                     help="单模板 payload 组合上限，0 表示不限制（默认 500）")
    ctl.add_argument("--max-endpoints", type=_num_type("max_endpoints", int), metavar="N",
                     help="API 规范/上传候选端点上限（默认 120）")
    ctl.add_argument("--exploit-cmd", metavar="CMD",
                     help="命令注入确认后执行的验证命令（默认 id）")
    ctl.add_argument("--jwt-wordlist", metavar="FILE",
                     help="JWT HS256 爆破字典（默认内置常用密钥表）")
    ctl.add_argument("--dump-limit", type=_num_type("dump_limit", int), metavar="N",
                     help="SQLi 取数行数上限（默认 20）")
    ctl.add_argument("--upload-probe-only", action="store_true",
                     help="上传模块只识别表单能力，不写入任何文件")
    ctl.add_argument("--gen-payload", metavar="KIND", choices=[
        "java", "php", "python", "dotnet", "gopher-redis", "gopher-cron"],
        help="只生成利用载荷（不扫描）: java/php/python/dotnet/"
             "gopher-redis/gopher-cron")
    ctl.add_argument("--gen-cmd", default="id", metavar="CMD",
                     help="载荷中要执行的命令（默认 id）")
    ctl.add_argument("--gen-chain", metavar="CHAIN",
                     help="ysoserial/phpggc 链名，如 CommonsCollections6 / ThinkPHP/RCE1")
    ctl.add_argument("--gen-host", metavar="HOST",
                     help="gopher 载荷的目标主机（默认 127.0.0.1）")
    ctl.add_argument("--gen-port", type=_port_type, default=6379,
                     help="gopher 载荷的目标端口（默认 6379）")

    svc = p.add_argument_group("服务级利用（v13）")
    svc.add_argument("--redis", action="append", default=[], metavar="HOST:PORT",
                     help="指定 Redis 目标（可多次），默认探测目标主机的 6379")
    svc.add_argument("--redis-webroot", metavar="DIR",
                     help="Redis 写 WebShell 的 Web 根目录，如 /var/www/html")
    svc.add_argument("--redis-ssh-key", metavar="FILE",
                     help="用 Redis 写入 ~/.ssh/authorized_keys 的公钥文件")
    svc.add_argument("--redis-cron", metavar="CMD",
                     help="用 Redis 写入 /var/spool/cron 的命令")
    svc.add_argument("--mysql", metavar="HOST:PORT",
                     help="指定 MySQL 目标（默认探测目标主机 3306）")
    svc.add_argument("--mysql-users", metavar="U1,U2",
                     help="覆盖 MySQL 弱口令用户表")
    svc.add_argument("--mysql-passwords", metavar="P1,P2",
                     help="覆盖 MySQL 弱口令口令表")
    svc.add_argument("--mysql-webroot", metavar="DIR",
                     help="MySQL INTO OUTFILE 写 WebShell 的 Web 根目录")
    svc.add_argument("--jolokia-agent", metavar="PATH",
                     help="Jolokia jvmtiAgentLoad 使用的 agent jar 路径")

    v14 = p.add_argument_group("v14 新能力")
    v14.add_argument("--gui", action="store_true",
                     help="启动图形界面（Tkinter，命令行模式完整保留）")
    v14.add_argument("--oob-server", metavar="URL",
                     help="interactsh 兼容服务端，自动生成子域并轮询回连")
    v14.add_argument("--oob-listen", metavar="ADDR",
                     help="本地 OOB 信标监听，如 0.0.0.0:8888（内网自测）")
    v14.add_argument("--auth-a", metavar="CRED",
                     help="账号 A 的 Cookie 或 Header（越权对比）")
    v14.add_argument("--auth-b", metavar="CRED",
                     help="账号 B 的 Cookie 或 Header")
    v14.add_argument("--login-url", metavar="URL", help="表单登录地址（自动维持会话）")
    v14.add_argument("--login-data", metavar="BODY",
                     help="登录表单体，含 {user}/{pass} 占位符")
    v14.add_argument("--login-user", metavar="U", help="登录用户名")
    v14.add_argument("--login-pass", metavar="P", help="登录口令")
    v14.add_argument("--login-token-regex", metavar="RE",
                     help="从登录响应提取令牌的正则（第 1 组）")
    v14.add_argument("--db", metavar="FILE",
                     help="SQLite 结果库（默认 ~/.webscanner/results.db）")
    v14.add_argument("--resume", metavar="SCAN_ID",
                     help="续跑：载入历史发现，已知项不再重复报")
    v14.add_argument("--diff", dest="diff_scan", metavar="SCAN_ID",
                     help="与历史扫描对比：新增与已修复")
    v14.add_argument("--sarif", metavar="FILE",
                     help="SARIF 2.1.0 报告（GitHub Code Scanning 可直接吃）")
    v14.add_argument("--redact", dest="redact", action="store_true",
                     default=None,
                     help="报告脱敏证据（Authorization/Cookie/密码/令牌；"
                          "默认不脱敏）")
    v14.add_argument("--no-redact", dest="redact", action="store_false",
                     help="报告不脱敏证据（默认行为，兼容旧命令）")
    v14.add_argument("--render", action="store_true",
                     help="Playwright 渲染爬虫（需 pip install playwright）")
    v14.add_argument("--new-module", metavar="NAME",
                     help="生成模块脚手架 modules/NAME.py 后退出")
    v14.add_argument("--broker", metavar="URL",
                     help="分布式队列，如 redis://127.0.0.1:6379/0")
    v14.add_argument("--worker", action="store_true",
                     help="以 worker 模式消费 --broker 队列")
    v14.add_argument("--enqueue", metavar="FILE",
                     help="把目标文件投递进队列后退出")
    v14.add_argument("--min-severity", dest="min_severity",
                     choices=["low", "medium", "high", "critical"],
                     help="只保留该等级及以上的发现（默认 medium；low=全量）")
    v14.add_argument("--no-http-capture", dest="capture_http",
                     action="store_false",
                     help="不在发现里附带请求/响应报文（默认附带）")

    misc = p.add_argument_group("运行模式")
    misc.add_argument("--config", metavar="FILE", help="从 scanner.cfg 读取默认参数")
    misc.add_argument("-r", "--input-request", metavar="FILE",
                      help="导入原始 HTTP 请求（Burp「Copy as raw」），自动还原目标/头/Cookie/body")
    misc.add_argument("--scheme", choices=["http", "https"], default="http",
                      help="配合 --input-request 使用：目标协议（默认 http）")
    misc.add_argument("--session-out", metavar="FILE",
                      help="把战利品（凭据/令牌/读取的文件/Shell/端点）导出 JSON")
    misc.add_argument("--parallel", action="store_true",
                      help="被动模块并行执行（更快，日志会交错）")
    misc.add_argument("--no-chains", dest="chains", action="store_false",
                      help="关闭攻击链组装与 pivot")
    misc.add_argument("-f", "--targets", metavar="FILE", help="批量扫描目标文件（每行一个）")
    misc.add_argument("--concurrency", type=_concurrency_type, default=3, help="批量扫描并发目标数（默认 3）")
    misc.add_argument("--web", action="store_true", help="启动 Web UI（Flask）")
    misc.add_argument("--stats", action="store_true",
                      help="输出自检信息（模块数 / 规则数 / 分类数）后退出")
    misc.add_argument("-y", "--yes", action="store_true", help="跳过授权确认（自动化用）")

    v15 = p.add_argument_group("23 项整合（资产/API/报告/交付/监控）")
    v15.add_argument("--lang", choices=["zh", "en", "zh-cn", "en-us"],
                     metavar="LANG",
                     help="报告语言 zh/en（默认 zh；en 时 HTML/MD 走多语言模板）")
    v15.add_argument("--delivery", metavar="ZIP",
                     help="交付包 zip（报告+证据+原始数据，含 sha256 清单）")
    v15.add_argument("--burp-import", metavar="XML",
                     help="导入 Burp XML：流量作种子、Scanner 问题并入结果"
                          "（无目标时以首条种子为目标）")
    v15.add_argument("--burp-export", metavar="XML",
                     help="把发现导出为 Burp issues XML")
    v15.add_argument("--webhook", metavar="URL",
                     help="扫描完成通知 Webhook（钉钉/飞书/企业微信/通用）")
    v15.add_argument("--webhook-channel",
                     choices=["dingtalk", "feishu", "wecom", "generic"],
                     help="Webhook 通道（默认 generic）")
    v15.add_argument("--webhook-secret", metavar="SECRET",
                     help="钉钉/飞书 Webhook 签名密钥")
    v15.add_argument("--monitor-interval", metavar="INTERVAL",
                     help="持续监控：定时重扫间隔，如 300/5m/1h"
                          "（新增发现告警，配合 --webhook）")
    v15.add_argument("--monitor-state", metavar="JSON",
                     help="监控基线状态文件（默认 monitor_state.json）")
    v15.add_argument("--monitor-runs", type=_num_type("monitor_runs", int),
                     metavar="N", help="监控轮数上限（默认持续到 Ctrl-C）")
    v15.add_argument("--api-spec", metavar="FILE|URL",
                     help="导入 OpenAPI/Swagger 规范（本地文件或作用域内 URL），"
                          "逐接口测参")
    v15.add_argument("--api-param-max", type=_num_type("api_param_max", int),
                     metavar="N", help="API 逐接口测参请求上限（0=默认 60）")
    v15.add_argument("--dict-dir", metavar="DIR",
                     help="字典目录（dict_manager 管理；dirbust 读 dirs.txt）")
    v15.add_argument("--dict-init", metavar="DIR",
                     help="把内置种子字典落盘到该目录后退出")
    v15.add_argument("--yaml-rules", metavar="DIR|FILE",
                     help="自定义 YAML 规则目录/文件（默认 rules/）")
    v15.add_argument("--no-yaml-rules", action="store_true",
                     help="禁用自定义 YAML 规则模块")
    v15.add_argument("--no-crtsh", dest="crtsh", action="store_false",
                     default=None, help="禁用 crt.sh 证书透明日志查询")
    v15.add_argument("--crtsh-timeout",
                     type=_num_type("crtsh_timeout", float), metavar="SEC",
                     help="crt.sh 查询超时秒数（默认 15）")
    v15.add_argument("--recursive-subdomains", action="store_true",
                     help="存活子域名自动作为新目标递归全流程扫描"
                          "（passive 下不递归；遵守 --no-exploit/--redact）")
    v15.add_argument("--recursive-depth",
                     type=_num_type("recursive_depth", int), metavar="N",
                     help="子域递归层数（默认 1，只扫一层子域，最大 5）")
    v15.add_argument("--recursive-max",
                     type=_num_type("recursive_max_targets", int), metavar="N",
                     help="递归子目标总数上限（默认 50，防爆）")
    v15.add_argument("--subdomain-max",
                     type=_num_type("subdomain_max_candidates", int),
                     metavar="N", help="子域名候选上限（默认 600）")
    v15.add_argument("--port-spec", metavar="SPEC",
                     help='自定义端口，如 "22,80,8000-8010"（默认内置表）')
    v15.add_argument("--dirbust-level", choices=["quick", "standard", "deep"],
                     help="目录字典分级（默认 standard）")
    v15.add_argument("--dirbust-depth", type=_num_type("dirbust_depth", int),
                     metavar="N", help="目录递归总层数（默认 2，<=1 不递归）")
    v15.add_argument("--dirbust-max-requests",
                     type=_num_type("dirbust_max_requests", int), metavar="N",
                     help="目录枚举总请求上限（默认 1500）")
    v15.add_argument("--smuggle-wait", type=_num_type("smuggle_wait", float),
                     metavar="SEC", help="HTTP 走私探针等待上限秒（默认 6）")
    v15.add_argument("--smuggle-threshold",
                     type=_num_type("smuggle_threshold", float), metavar="SEC",
                     help="HTTP 走私时序延迟阈值秒（默认 2）")
    v15.add_argument("--plugin-market", metavar="CMD",
                     choices=["list", "installed", "verify", "update"],
                     help="插件市场：list/installed/verify/update 后退出")
    v15.add_argument("--plugin-install", metavar="NAME",
                     help="从插件市场索引安装插件后退出（加载仍需 --plugins）")
    v15.add_argument("--plugin-uninstall", metavar="NAME",
                     help="卸载市场安装的插件后退出")
    v15.add_argument("--plugin-index", metavar="FILE|URL",
                     help="插件市场索引（默认 plugins/index.example.json）")
    v15.add_argument("--plugin-dir", metavar="DIR",
                     help="插件安装目录（默认 plugins）")
    v15.add_argument("--diff-reports", nargs=2, metavar=("OLD", "NEW"),
                     help="对比两份 JSON 扫描报告（新增/已修复/持续）后退出")
    v15.add_argument("--diff-out", metavar="FILE",
                     help="--diff-reports 结果写入文件（.json 写 JSON，否则 Markdown）")

    # C 组：代理池 / 断点续扫 / 增量 / 重放 / 误报（各模块自带注册函数）
    from core.proxy_pool import add_proxy_arguments
    from core.resume import add_resume_arguments
    from core.incremental import add_incremental_arguments
    from core.false_positive import add_mark_fp_arguments
    from utils.replay import add_replay_arguments
    add_proxy_arguments(p)
    add_resume_arguments(p)
    add_incremental_arguments(p)
    add_replay_arguments(p)
    add_mark_fp_arguments(p)

    return p.parse_args()


