#!/usr/bin/env python3
"""
WebVulnScanner — 全功能 Web 漏洞扫描工具（含自动化 PoC 验证）
Author : 火柴
GitHub : https://github.com/huocai250
Warning: 仅供授权渗透测试与安全研究使用，未经授权扫描属于违法行为！

定位：检测 + 利用验证型扫描器 —— 探测漏洞 → 验证可利用性 → 取回证据 → 组装攻击链 → 给出整改建议。
      ``--no-exploit`` 可切回纯检测模式。
"""
import os
import re
import sys
import argparse
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core import colors
from core.version import __tool_version__
from core.colors import banner, log, raw, Colors
from core.config import (ConfigError, ScanConfig, validate_config,
                         validate_concurrency, validate_numeric,
                         validate_skip_names)
from core.engine import run_scan, total_checks, DISPLAY
from core.configfile import load_config_file
from core.batch import run_batch, load_targets
from core.rawrequest import load_raw_request
from utils.http import parse_cookies
from utils.report import (print_terminal, save_json, save_html,
                          save_markdown, save_csv, save_sarif, save_pdf)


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
                    help="并发线程数（默认 10，上限 256）")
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


def build_config(args, target: str) -> ScanConfig:
    # 1) 起点：默认值
    cfg = ScanConfig(target=target or "")

    # 1.5) 原始请求导入（Burp 抓包）：决定目标、头、Cookie
    if getattr(args, "input_request", None):
        try:
            req = load_raw_request(args.input_request, getattr(args, "scheme", "http"))
        except (OSError, ValueError) as e:
            # 显式给了 -r 却导入失败：继续扫只会扫错目标，必须停
            log("ERROR", f"原始请求导入失败，已停止扫描: {e}")
            raise SystemExit(2) from None
        else:
            cfg.target = req["target"]
            cfg.headers.update(req["headers"])
            cfg.cookies.update(req["cookies"])
            log("INFO", f"已导入原始请求: {req['method']} {cfg.target}")

    # 2) 配置文件覆盖：显式指定了 --config 却加载失败时必须报错停扫。
    # 此前只打 WARN 就用默认值继续——proxy/scope/passive 等关键项
    # 静默失效，等于在用户不知情时裸连/越界扫描。
    if args.config:
        try:
            for k, v in load_config_file(args.config).items():
                setattr(cfg, k, v)
        except Exception as e:
            log("ERROR", f"配置文件加载失败，已停止扫描: {e}")
            raise SystemExit(2) from None

    # 3) 命令行覆盖（仅当显式给出）
    def ov(attr, val):
        if val is not None:
            setattr(cfg, attr, val)

    ov("threads", args.threads); ov("timeout", args.timeout); ov("retries", args.retries)
    ov("proxy", args.proxy); ov("delay", args.delay); ov("jitter", args.jitter)
    ov("rate", args.rate); ov("max_urls", args.max_urls); ov("max_depth", args.max_depth)
    ov("canary", args.canary); ov("wordlist_file", args.wordlist)
    ov("subdomain_wordlist", args.subdomain_wordlist); ov("plugins_dir", args.plugins)
    ov("templates_dir", args.templates); ov("max_requests", args.max_requests)
    ov("poc_dirs", args.pocs); ov("poc_ids", args.poc)
    ov("poc_tags", args.poc_tags); ov("poc_severity", args.poc_severity)
    ov("json_out", args.output); ov("html_out", args.html); ov("md_out", args.md)
    ov("csv_out", args.csv); ov("log_out", args.log)
    ov("pdf_out", args.pdf); ov("report_title", args.report_title)
    ov("report_org", args.report_org)
    ov("exploit_cmd", args.exploit_cmd); ov("jwt_wordlist", args.jwt_wordlist)
    ov("parallel_workers", args.parallel_workers); ov("max_combos", args.max_combos)
    ov("max_endpoints", args.max_endpoints)
    if args.webroot:
        cfg.webroots = list(dict.fromkeys(args.webroot))
    ov("dump_limit", args.dump_limit)

    # v14: OOB 信标 / 双账号 / 登录 / 库 / 分布式
    ov("oob_server", args.oob_server); ov("oob_listen", args.oob_listen)
    ov("auth_a", args.auth_a); ov("auth_b", args.auth_b)
    ov("login_url", args.login_url); ov("login_data", args.login_data)
    ov("login_user", args.login_user); ov("login_pass", args.login_pass)
    ov("login_token_regex", args.login_token_regex)
    ov("db_path", args.db); ov("resume", args.resume)
    ov("diff_scan", args.diff_scan); ov("sarif_out", args.sarif)
    ov("broker", args.broker)
    ov("min_severity", getattr(args, "min_severity", None))
    if getattr(args, "capture_http", True) is False:
        cfg.capture_http = False
    if args.render:      cfg.render = True
    if getattr(args, "redact", None) is not None: cfg.redact = bool(args.redact)
    if args.worker:      cfg.worker = True
    # v13 服务级利用 / 会话导出
    ov("redis_target", list(args.redis) if args.redis else None)
    ov("redis_webroot", args.redis_webroot); ov("redis_ssh_key", args.redis_ssh_key)
    ov("redis_cron", args.redis_cron); ov("mysql_target", args.mysql)
    ov("mysql_webroot", args.mysql_webroot); ov("jolokia_agent", args.jolokia_agent)
    ov("session_out", args.session_out)
    if args.mysql_users:
        cfg.mysql_users = _split(args.mysql_users)
    if args.mysql_passwords:
        cfg.mysql_passwords = _split(args.mysql_passwords)
    if getattr(args, "parallel", False): cfg.parallel = True
    if getattr(args, "chains", True) is False: cfg.chains = False

    # ---- 23 项整合：A/B/C/D/E 组开关映射（未给则保持默认/配置文件值）----
    ov("report_lang", getattr(args, "lang", None))
    ov("delivery_out", getattr(args, "delivery", None))
    ov("burp_import", getattr(args, "burp_import", None))
    ov("burp_export", getattr(args, "burp_export", None))
    ov("webhook_url", getattr(args, "webhook", None))
    ov("webhook_channel", getattr(args, "webhook_channel", None))
    ov("webhook_secret", getattr(args, "webhook_secret", None))
    ov("monitor_interval", getattr(args, "monitor_interval", None))
    ov("monitor_state", getattr(args, "monitor_state", None))
    ov("monitor_runs", getattr(args, "monitor_runs", None))
    ov("api_param_max", getattr(args, "api_param_max", None))
    ov("dict_dir", getattr(args, "dict_dir", None))
    ov("crtsh_timeout", getattr(args, "crtsh_timeout", None))
    ov("subdomain_max_candidates", getattr(args, "subdomain_max", None))
    ov("port_spec", getattr(args, "port_spec", None))
    ov("dirbust_level", getattr(args, "dirbust_level", None))
    ov("dirbust_depth", getattr(args, "dirbust_depth", None))
    ov("dirbust_max_requests", getattr(args, "dirbust_max_requests", None))
    ov("smuggle_wait", getattr(args, "smuggle_wait", None))
    ov("smuggle_threshold", getattr(args, "smuggle_threshold", None))
    ov("checkpoint_db", getattr(args, "checkpoint_db", None))
    ov("checkpoint_id", getattr(args, "checkpoint_id", None))
    ov("incremental_db", getattr(args, "incremental_db", None))
    ov("incremental_near", getattr(args, "incremental_near", None))
    ov("fp_db", getattr(args, "fp_db", None))
    if getattr(args, "crtsh", None) is False:
        cfg.crtsh_enabled = False
    if getattr(args, "yaml_rules", None):
        cfg.yaml_rules_dir = args.yaml_rules
    if getattr(args, "no_yaml_rules", False):
        cfg.yaml_rules_dir = ""          # 空串=禁用（custom_rules 约定）
    api_spec = getattr(args, "api_spec", None)
    if api_spec:
        if api_spec.lower().startswith(("http://", "https://")):
            cfg.api_spec_url = api_spec
        else:
            cfg.api_spec_file = api_spec
    # 代理池：仅在显式给了池/文件时套用 CLI 策略参数，避免 argparse
    # 默认值（round_robin/3/60）覆盖配置文件里写好的策略。
    if getattr(args, "proxy_pool", None) or getattr(args, "proxy_file", None):
        from core.proxy_pool import apply_proxy_args
        try:
            apply_proxy_args(cfg, args)
        except Exception as e:                   # noqa: BLE001
            log("ERROR", f"代理池参数无效，已停止扫描: {e}")
            raise SystemExit(2) from None
    # 组合校验：给了续扫 id / 增量阈值却没给库，静默失效比报错更危险
    if cfg.checkpoint_id and not cfg.checkpoint_db:
        log("ERROR", "--checkpoint-id 须配合 --checkpoint-db 使用")
        raise SystemExit(2)
    if cfg.incremental_near is not None and not cfg.incremental_db:
        log("ERROR", "--incremental-near 须配合 --incremental-db 使用")
        raise SystemExit(2)
    if cfg.monitor_interval:
        try:
            from core.monitor import parse_interval
            parse_interval(cfg.monitor_interval)
        except ValueError as e:
            log("ERROR", f"监控间隔无效，已停止扫描: {e}")
            raise SystemExit(2) from None
    if cfg.burp_import and not os.path.exists(cfg.burp_import):
        log("ERROR", f"Burp 导入文件不存在，已停止扫描: {cfg.burp_import}")
        raise SystemExit(2)

    if args.upload_probe_only: cfg.upload_probe_only = True
    if args.exploit is False:  cfg.exploit = False

    if args.random_agent: cfg.random_agent = True
    if args.verify_ssl:   cfg.verify_ssl = True
    if args.no_crawl:     cfg.crawl = False
    if args.passive:      cfg.passive = True
    if args.auto_report:  cfg.auto_report = True
    if args.scope:        cfg.scope = args.scope
    if args.cookie:       cfg.cookies = parse_cookies(args.cookie)
    if args.poc_all:      cfg.poc_all = True
    if args.poc_only:     cfg.poc_only = True
    if args.list_pocs:    cfg.list_pocs = True
    if args.header:
        hdrs = dict(cfg.headers)
        for h in args.header:
            if ":" in h:
                k, v = h.split(":", 1)
                hdrs[k.strip()] = v.strip()
        cfg.headers = hdrs

    # skip 集合（支持 --skip a,b 与多次 --skip a --skip b）
    skip = {str(x).strip().lower() for x in cfg.skip}
    for item in args.skip:
        skip |= {x.lower() for x in _split(item)}
    if args.fast:
        # 快速模式：跳过耗时/重型的模块（含 v13 的服务级利用）
        skip |= {"ports", "dirbust", "lfi", "subdomain", "log4shell",
                 "redis", "mysql", "tomcat", "activemq", "jolokia",
                 "nacos", "solr", "es", "docker", "k8s", "ssh", "smb",
                 "reuse", "mysql", "poc"}
    cfg.skip = skip

    # 参数校验（配置文件值在此兜底；CLI 值已在 argparse 层校验）：
    # 越界/--skip 写错名直接报错停扫，不带着错误参数发请求。
    try:
        validate_config(cfg)
        from core import registry
        known = {getattr(c, "name", c.__name__)
                 for c in registry.all_scanners()}
        if cfg.plugins_dir:
            from core.plugins import load_plugins
            known |= {getattr(c, "name", c.__name__)
                      for c in load_plugins(cfg.plugins_dir)}
        validate_skip_names(cfg.skip, known)
    except ConfigError as e:
        log("ERROR", f"参数校验失败，已停止扫描: {e}")
        raise SystemExit(2) from None

    if getattr(args, "login_url", None):
        from core.login import apply_login
        apply_login(cfg)
    return cfg


def authorize(target: str, assume_yes: bool) -> bool:
    raw(f"{Colors.YELLOW}{'─'*65}")
    raw("  ⚠  警告：本工具仅供授权渗透测试使用")
    raw("      未经目标系统书面授权，扫描行为属于违法行为！")
    raw(f"{'─'*65}{Colors.RESET}")
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        return True
    try:
        ans = input(f"  确认已获得对 {target} 的书面授权？[y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return ans in ("y", "yes")


def _redact_findings(result, enabled=False):
    """报告落盘前把凭据/PII 抹掉（仅 --redact 时）。

    detail/evidence/url/http 报文/攻击链证据全覆盖——此前只抹
    evidence，detail 里写的 "password=..."、url 查询串里的 token
    照样进报告。返回快照供调用方还原，避免影响 diff/入库。
    """
    if not enabled:
        return []
    from utils.report import _redact_text
    saved = []
    for f in result.findings:
        snap = {k: getattr(f, k, "") for k in
                ("detail", "evidence", "url",
                 "http_request", "http_response")}
        saved.append((f, snap))
        for key, value in snap.items():
            setattr(f, key, _redact_text(str(value or "")))
    for chain in getattr(result, "chains", []) or []:
        if isinstance(chain, dict):
            saved.append((chain, dict(chain)))
            for key in ("detail", "evidence", "name"):
                if chain.get(key):
                    chain[key] = _redact_text(str(chain[key]))
    return saved


def _restore_findings(saved):
    for obj, snap in saved:
        if isinstance(obj, dict):
            obj.clear()
            obj.update(snap)
        elif isinstance(snap, dict):
            for key, value in snap.items():
                setattr(obj, key, value)
        else:                       # 旧快照格式兼容
            obj.evidence = snap


def save_reports(cfg: ScanConfig, result, suffix: str = "", notify: bool = True):
    def path(base):
        if not base or not suffix:
            return base
        stem, ext = os.path.splitext(base)
        return f"{stem}_{suffix}{ext}"
    saved = _redact_findings(result, getattr(cfg, "redact", False))
    tpl = {"title": getattr(cfg, "report_title", None) or "",
           "org": getattr(cfg, "report_org", None) or ""}
    lang = getattr(cfg, "report_lang", "zh") or "zh"
    try:
        if cfg.json_out: save_json(result, path(cfg.json_out))
        if lang.lower().startswith("en"):
            # 英文报告走多语言模板；中文（默认）保持原报告函数不变
            from utils.report_i18n import save_report_i18n
            if cfg.html_out:
                save_report_i18n(result, path(cfg.html_out), lang="en")
            if cfg.md_out:
                save_report_i18n(result, path(cfg.md_out), lang="en")
        else:
            if cfg.html_out: save_html(result, path(cfg.html_out), template=tpl)
            if cfg.md_out:   save_markdown(result, path(cfg.md_out))
        if cfg.csv_out:  save_csv(result, path(cfg.csv_out))
        if getattr(cfg, "sarif_out", None):
            save_sarif(result, path(cfg.sarif_out),
                       redact=getattr(cfg, "redact", False))
        if getattr(cfg, "pdf_out", None):
            save_pdf(result, path(cfg.pdf_out), template=tpl)
        if cfg.auto_report and not any([cfg.json_out, cfg.html_out, cfg.md_out,
                                        cfg.csv_out, getattr(cfg, "sarif_out", None),
                                        getattr(cfg, "pdf_out", None)]):
            auto = f"report_{suffix or datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
            if lang.lower().startswith("en"):
                from utils.report_i18n import save_report_i18n
                save_report_i18n(result, auto, lang="en")
            else:
                save_html(result, auto, template=tpl)
        if getattr(cfg, "delivery_out", None):
            try:
                from utils.delivery import build_delivery_package
                pkg = build_delivery_package(
                    result, path(cfg.delivery_out), lang=lang,
                    redact=getattr(cfg, "redact", False))
                log("INFO", f"交付包已生成: {pkg['path']}"
                            f"（{len(pkg['entries'])} 个文件，"
                            f"sha256={pkg['sha256'][:16]}…）")
            except Exception as e:               # noqa: BLE001
                log("WARN", f"交付包生成失败: {e}")
        if getattr(cfg, "burp_export", None):
            try:
                from utils.burp import export_findings_to_burp_xml
                export_findings_to_burp_xml(result, path(cfg.burp_export))
                log("INFO", f"Burp issues XML 已导出: {path(cfg.burp_export)}")
            except Exception as e:               # noqa: BLE001
                log("WARN", f"Burp 导出失败: {e}")
        if notify and getattr(cfg, "webhook_url", None):
            # 在脱敏快照内发送：--redact 时通知文案同样不带凭据
            try:
                from utils.webhook import notify_scan_result
                resp = notify_scan_result(
                    cfg.webhook_url, result,
                    channel=getattr(cfg, "webhook_channel", "generic")
                    or "generic",
                    secret=getattr(cfg, "webhook_secret", None))
                if resp.get("ok"):
                    log("INFO", f"Webhook 通知已发送"
                                f"（{resp.get('channel')} HTTP {resp.get('status')}）")
                else:
                    log("WARN", f"Webhook 通知失败: {resp.get('error')}")
            except Exception as e:               # noqa: BLE001
                log("WARN", f"Webhook 通知失败: {e}")
    finally:
        _restore_findings(saved)
    store = getattr(result, "store", None)
    if cfg.session_out and store is not None:
        store.save(path(cfg.session_out) or cfg.session_out,
                   redact=getattr(cfg, "redact", False))
        log("INFO", f"战利品已导出: {cfg.session_out}（{store.summary_line()}）")


def _print_stats():
    """自检：模块数 / 规则数 / 分类数 / 登记缺失。"""
    from core import registry
    from core.categories import ALL as CATEGORIES

    scanners = registry.all_scanners()
    missing_order, missing_display = registry.missing_meta()
    names = [getattr(c, "name", c.__name__) for c in scanners]
    passive = sum(1 for c in scanners if getattr(c, "passive", False))
    raw(f"{__tool_version__} 自检")
    raw(f"  模块     : {len(scanners)}（被动 {passive}）")
    raw(f"  规则/签名: {registry.checks_total()}")
    raw(f"  分类     : {len(CATEGORIES)}")
    raw(f"  规则表   : {len(registry.PAYLOAD_TABLE)} 个模块登记")
    raw(f"  执行顺序 : {', '.join(names[:8])} ...")
    if missing_order or missing_display:
        raw(f"  {Colors.YELLOW}未登记 ORDER: {missing_order}{Colors.RESET}")
        raw(f"  {Colors.YELLOW}未登记 DISPLAY: {missing_display}{Colors.RESET}")
    else:
        raw("  登记完整 : ORDER / DISPLAY 均无遗漏")
    try:
        from core.chains import CHAIN_RULES
        raw(f"  攻击链   : {len(CHAIN_RULES)} 条")
    except Exception:
        pass


def _print_diff(d: dict):
    """打印与历史扫描的差异（新增 / 已修复）。"""
    raw(f"{Colors.BOLD}▶ 与历史扫描对比{Colors.RESET}")
    raw(f"  新增 {len(d['added'])} 项 | 已修复 {len(d['fixed'])} 项 "
        f"| 持续存在 {d['same']} 项")
    for item in d["added"][:10]:
        raw(f"  {Colors.RED}+ [{item['severity']}] {item['category']} "
            f"{item['detail'][:60]}{Colors.RESET}")
    for item in d["fixed"][:10]:
        raw(f"  {Colors.GREEN}- [{item['severity']}] {item['category']} "
            f"{item['detail'][:60]}{Colors.RESET}")
    raw("")


def _persist(cfg: ScanConfig, result):
    """把结果写入 SQLite；--diff 时同步输出差异。"""
    from core import db as results_db
    try:
        store = results_db.open_db(cfg.db_path or results_db.default_path())
    except Exception as e:                        # noqa: BLE001
        log("WARN", f"结果库打开失败: {e}")
        return
    try:
        if cfg.diff_scan:
            _print_diff(store.diff(cfg.diff_scan, result))
        scan_id = store.save(result)
        log("INFO", f"结果已入库: scan_id={Colors.BOLD}{scan_id}{Colors.RESET}"
                    f"（{store.path}）")
        log("INFO", f"续跑参数: --resume {scan_id} / --diff {scan_id}")
    finally:
        store.close()


def safe_host(target: str) -> str:
    h = re.sub(r'^https?://', '', target).split("/")[0]
    return re.sub(r'[^\w.-]', '_', h) or "target"


def run_single(args):
    cfg = build_config(args, args.target)
    colors.configure(log_path=cfg.log_out, quiet=args.quiet, no_color=args.no_color)
    banner()
    if not authorize(cfg.normalized_target(), args.yes):
        raw(f"{Colors.RED}[!] 未确认授权，已终止。{Colors.RESET}")
        colors.close(); sys.exit(1)

    target = cfg.normalized_target()
    log("INFO", f"目标: {Colors.CYAN}{Colors.BOLD}{target}{Colors.RESET}")
    log("INFO", f"线程: {cfg.threads} | 超时: {cfg.timeout}s | 代理: {cfg.proxy or '无'} "
                f"| 模式: {'被动' if cfg.passive else '主动'}")
    log("INFO", f"作用域: {', '.join(cfg.scope) or cfg.host()} | canary: {cfg.canary}")
    log("INFO", f"内置检测规则/签名: {Colors.BOLD}{total_checks(cfg)}+{Colors.RESET} 条"
                f"（模板 + 敏感路径 + 指纹 + 载荷 + 端口 + 字典 + PoC）")
    log("INFO", f"时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    def scan_once():
        result = run_scan(cfg, verbose=True)
        raw(f"\n{Colors.PURPLE}{'─'*55}{Colors.RESET}")
        print_terminal(result)
        # 监控模式下完成通知改由新增发现告警承担，避免每轮刷屏
        save_reports(cfg, result, notify=not cfg.monitor_interval)
        if cfg.db_path or cfg.diff_scan:
            _persist(cfg, result)
        return result

    if cfg.monitor_interval:
        from core.monitor import Monitor
        if cfg.checkpoint_db:
            log("WARN", "监控与断点续扫同时启用：后续轮次会跳过已完成"
                        "模块（检查点语义），如需每轮全量请去掉 --checkpoint-db")

        def on_new(tgt, new_findings):
            log("VULN", f"[监控] {tgt} 新增 {len(new_findings)} 条发现")
            for item in new_findings[:10]:
                log("VULN", f"  + [{item.get('severity')}] "
                            f"{item.get('category')} {item.get('detail', '')[:80]}")
            if cfg.webhook_url:
                try:
                    from utils.webhook import notify_new_findings
                    resp = notify_new_findings(
                        cfg.webhook_url, tgt, new_findings,
                        channel=cfg.webhook_channel or "generic",
                        secret=cfg.webhook_secret)
                    if not resp.get("ok"):
                        log("WARN", f"监控告警 Webhook 失败: {resp.get('error')}")
                except Exception as e:           # noqa: BLE001
                    log("WARN", f"监控告警 Webhook 失败: {e}")

        state_path = cfg.monitor_state or "monitor_state.json"
        log("INFO", f"持续监控已启用：间隔 {cfg.monitor_interval}，"
                    f"基线 {state_path}"
                    + (f"，共 {cfg.monitor_runs} 轮" if cfg.monitor_runs
                       else "，Ctrl-C 停止"))
        monitor = Monitor([target], lambda _t: scan_once(),
                          interval=cfg.monitor_interval, on_new=on_new,
                          state_path=state_path)
        try:
            monitor.run(max_runs=cfg.monitor_runs)
        except KeyboardInterrupt:
            log("WARN", "监控已停止")
    else:
        scan_once()
    colors.close()


def run_targets_file(args):
    colors.configure(log_path=args.log, quiet=args.quiet, no_color=args.no_color)
    banner()
    targets = load_targets(args.targets)
    if not targets:
        raw(f"{Colors.RED}[!] 目标文件为空。{Colors.RESET}"); return
    if not authorize(f"{len(targets)} 个目标", args.yes):
        raw(f"{Colors.RED}[!] 未确认授权，已终止。{Colors.RESET}")
        colors.close(); sys.exit(1)

    base = build_config(args, targets[0])
    results = run_batch(base, targets, concurrency=args.concurrency)

    raw(f"\n{Colors.PURPLE}{'═'*65}{Colors.RESET}")
    raw(f"{Colors.BOLD}  批量扫描汇总{Colors.RESET}")
    raw(f"{Colors.PURPLE}{'═'*65}{Colors.RESET}")
    for tgt in targets:
        res = results.get(tgt)
        if not res:
            continue
        if getattr(res, "error", None):
            raw(f"  {tgt}  →  {Colors.RED}扫描失败: {res.error}{Colors.RESET}")
            continue
        s = res.summary()
        raw(f"  {tgt}  →  风险 {res.risk_score()}/100 [{res.risk_grade()}]  "
            f"(C:{s['CRITICAL']} H:{s['HIGH']} M:{s['MEDIUM']} L:{s['LOW']})")
        save_reports(base, res, suffix=safe_host(tgt))
    colors.close()


def _handle_standalone(args):
    """独立子命令（不扫描）：返回退出码，未命中返回 None。"""
    from core.false_positive import handle_mark_fp_args
    code = handle_mark_fp_args(args)
    if code != -1:
        return code
    from utils.replay import handle_replay_args
    try:
        code = handle_replay_args(args)
    except (OSError, ValueError) as e:
        raw(f"{Colors.RED}[!] 请求重放失败: {e}{Colors.RESET}")
        return 2
    if code != -1:
        return code
    if getattr(args, "list_checkpoints", False):
        from core.resume import ResumeStore, default_path
        db = getattr(args, "checkpoint_db", None) or default_path()
        if not os.path.exists(db):
            raw(f"检查点库不存在: {db}")
            return 1
        store = ResumeStore(db)
        try:
            scans = store.list_scans()
            if not scans:
                raw("检查点库为空")
            for scan in scans:
                prog = store.progress(scan["scan_id"])
                raw(f"{scan['scan_id']}  [{scan['status']}]  {scan['target']}"
                    f"  任务 {prog['finished']}/{prog['total']}"
                    f"（{prog['percent']}%）")
        finally:
            store.close()
        return 0
    if getattr(args, "dict_init", None):
        from utils.dict_manager import init_dicts
        try:
            outcome = init_dicts(args.dict_init)
        except (OSError, ValueError) as e:
            raw(f"{Colors.RED}[!] 字典初始化失败: {e}{Colors.RESET}")
            return 2
        raw(f"{Colors.GREEN}[+] 种子字典已落盘: {args.dict_init} {outcome}"
            f"{Colors.RESET}")
        return 0
    plugin_cmd = getattr(args, "plugin_market", None)
    if plugin_cmd or getattr(args, "plugin_install", None) \
            or getattr(args, "plugin_uninstall", None):
        from core.plugin_market import main as market_main
        argv = []
        if getattr(args, "plugin_install", None):
            argv = ["install", args.plugin_install]
        elif getattr(args, "plugin_uninstall", None):
            argv = ["uninstall", args.plugin_uninstall]
        else:
            argv = [plugin_cmd]
        if getattr(args, "plugin_index", None):
            argv += ["--index", args.plugin_index]
        if getattr(args, "plugin_dir", None):
            argv += ["--dir", args.plugin_dir]
        return market_main(argv)
    return None


def main():
    args = parse_args()

    standalone = _handle_standalone(args)
    if standalone is not None:
        sys.exit(standalone)

    if getattr(args, "gen_payload", None):
        from modules.payloads import generate, JAVA_CHAINS, PHP_CHAINS
        kind = args.gen_payload
        chain = args.gen_chain
        if not chain:
            chain = "CommonsCollections6" if kind.lower() in ("java", "ysoserial") \
                else "ThinkPHP/RCE1"
        print(f"[*] 类型: {kind} | 链: {chain} | 命令: {args.gen_cmd}")
        print("[*] Java 可用链: " + ", ".join(JAVA_CHAINS))
        print("[*] PHP 可用链 : " + ", ".join(PHP_CHAINS))
        print("-" * 60)
        try:
            print(generate(kind, args.gen_cmd, chain=chain,
                           host=getattr(args, "gen_host", None) or "127.0.0.1",
                           port=getattr(args, "gen_port", 6379)))
        except ValueError as e:
            print(f"[!] {e}")
            sys.exit(1)
        return

    if getattr(args, "stats", False):
        _print_stats()
        return

    if getattr(args, "new_module", None):
        from core.scaffold import checklist, create_module
        try:
            path = create_module(args.new_module)
        except ValueError as e:
            raw(f"{Colors.RED}[!] {e}{Colors.RESET}")
            sys.exit(1)
        raw(f"{Colors.GREEN}[+] 已生成模块脚手架: {path}{Colors.RESET}")
        raw(checklist(args.new_module, os.path.basename(path)[:-3]
                      .replace("_", " ").title().replace(" ", "") + "Scanner"))
        return

    if getattr(args, "worker", False):
        from core.distributed import worker as _worker
        _worker(args.broker or "redis://127.0.0.1:6379/0")
        return

    if getattr(args, "enqueue", None):
        from core.distributed import enqueue as _enqueue, queue_len as _qlen
        broker = args.broker or "redis://127.0.0.1:6379/0"
        n = _enqueue(broker, load_targets(args.enqueue), threads=args.threads or 10)
        raw(f"{Colors.GREEN}[+] 已投递 {n} 个目标（队列长度 {_qlen(broker)}）{Colors.RESET}")
        return

    if getattr(args, "gui", False):
        try:
            from gui.app import main as gui_main
        except Exception as e:                    # noqa: BLE001
            raw(f"{Colors.RED}[!] 图形界面不可用: {e}{Colors.RESET}")
            raw("    请确认已安装 Tk（Linux: apt install python3-tk）")
            sys.exit(1)
        try:
            gui_main()
        except Exception as e:                    # noqa: BLE001
            if "display" in str(e).lower() or "tcl" in type(e).__name__.lower():
                raw(f"{Colors.YELLOW}[!] 当前环境没有图形显示（{e}）{Colors.RESET}")
                raw("    无头环境请用命令行模式：python main.py <目标> -y")
                sys.exit(1)
            raise
        return

    if getattr(args, "update_pocs", False):
        import importlib.util
        _spec = importlib.util.spec_from_file_location(
            "wvs_update_pocs",
            os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "tools", "update_pocs.py"))
        _mod = importlib.util.module_from_spec(_spec)
        _spec.loader.exec_module(_mod)
        sys.exit(_mod.main([]))

    if args.list_pocs:
        from modules.poc import list_pocs
        list_pocs(extra_dirs=args.pocs,
                  tag=",".join(args.poc_tags) if args.poc_tags else None,
                  quiet=args.quiet)
        return

    if args.web:
        from webui.app import main as web_main
        web_main(); return

    if args.targets:
        if getattr(args, "monitor_interval", None):
            raw(f"{Colors.RED}[!] --monitor-interval 仅支持单目标，"
                f"不能与 -f 批量同时使用{Colors.RESET}")
            sys.exit(2)
        run_targets_file(args); return

    if not args.target and not args.input_request \
            and getattr(args, "burp_import", None):
        # 无目标时以 Burp 流量首条种子为目标（作用域随之锁定该主机）
        try:
            from utils.burp import burp_seed_urls, import_burp_traffic
            seeds = burp_seed_urls(import_burp_traffic(args.burp_import))
        except Exception as e:                   # noqa: BLE001
            raw(f"{Colors.RED}[!] Burp 导入失败: {e}{Colors.RESET}")
            sys.exit(2)
        if not seeds:
            raw(f"{Colors.RED}[!] Burp 文件无流量种子，请显式给出目标"
                f"{Colors.RESET}")
            sys.exit(2)
        args.target = seeds[0]
        raw(f"[*] 以 Burp 首条种子为目标: {args.target}")

    if not args.target and not args.input_request:
        raw("用法: python main.py <目标URL>  |  -r req.txt  |  -f targets.txt  |  --web")
        sys.exit(1)

    run_single(args)


if __name__ == "__main__":
    main()
