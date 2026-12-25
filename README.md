# WebVulnScanner v14.4.0

> **全功能 Web 漏洞扫描工具｜检测 + 利用验证 + 攻击链编排**
> Author: 火柴 | GitHub: [huocai250](https://github.com/huocai250)
> ⚠️ **仅供授权渗透测试与安全研究使用，未经授权扫描属于违法行为！**

一句话：给它一个域名，它把**资产指纹 → 注入点 → 漏洞验证 → 利用取证 → 服务级利用 → 攻击链 → 整改建议**这一整条链走完，
报告里的每条结论后面都有可复现的输出（`root:x:0:0:`、`version()=5.7.44`、`uid=0(root)`、shell 回显、拿到的会话凭据），
而不是「疑似」两个字。

---

## ✨ v14.3 亮点

| 能力 | 说明 |
|---|---|
| **只测中高危** | `--min-severity` 双管齐下：低于门槛的发现直接丢弃，上限低于门槛的模块整块不跑（`medium` 下省掉 info/版本/头策略/HPP 四类噪音）；GUI 有同名下拉 |
| **报文可复现** | 每条漏洞自动附「请求行/头/body + 响应行/头/body」，终端一行摘要、Markdown/HTML 折叠展开、SARIF 带 `httpRequest`，默认脱敏 Cookie/Token |
| **GUI 能导入** | 目标支持「粘贴多个 / 导入 txt / 导入 Burp 原始请求」，额外头与 Cookie 单列输入；多目标可开「并发扫描」（2–16 路，单目标仍按线程数爬取），结果合并后统一导出 |
| **GUI 一屏看报文** | 双击结果：左「HTTP 请求」右「HTTP 响应」左右分栏同屏对照，可分别复制或一键复制完整详情 |
| **GUI 选项可滚动** | 左侧选项区分组卡片 + 竖向滚动（鼠标滚轮/触控板），小屏也不再截断，开始/停止按钮固定在底部 |

---

## ✨ v14.0 亮点

| 能力 | 说明 |
|---|---|
| **图形界面（新增）** | `python main.py --gui` 启动 Tkinter 桌面端（Windows / Linux / macOS 同一份代码，不需要浏览器）；纯命令行模式完整保留 |
| **自注册与自检** | 模块由 `core/registry.py` 统一发现，`--stats` 看模块数/规则数/登记遗漏；`--new-module NAME` 生成模块骨架 |
| **分类常量化** | 79 个分类收归 `core/categories.py`，带别名归并与 OWASP Top 10 映射 |
| **结果库与对比** | SQLite 入库（`--db`）、`--resume SCAN_ID` 续跑去重、`--diff SCAN_ID` 输出新增/已修复 |
| **SARIF + 脱敏** | `--sarif out.sarif` 直接喂给 GitHub Code Scanning / DefectDojo；默认不脱敏，加 `--redact` 才抹掉 Authorization/Cookie/密码/令牌/PII |
| **OOB 回连确认** | 自带 HTTP 信标（`--oob-listen 0.0.0.0:8888`）或接 interactsh（`--oob-server`），Log4Shell 从「已发送」变成「确认回连」 |
| **双账号越权与 API 规范** | `--auth-a/--auth-b` 带两份凭据对比响应；Swagger/OpenAPI 解析后逐端点重放查未授权 |
| **服务扩展** | Docker API 未授权 / K8s kubelet+apiserver / SSH·SMB 弱口令 / 凭据复用（5 个新模块） |
| **平台能力** | 无头渲染 `--render`（Playwright 可选）、分布式 `--broker/--worker/--enqueue`（Redis 可选）、登录会话维持 `--login-url` |
| **80 个模块** | 检测 + 利用一体，`--no-exploit` 一键退回纯检测 |

### v13.0 已有能力

| 能力 | 说明 |
|---|---|
| **服务级利用（新增 9 个模块）** | Redis 未授权写 Shell/SSH Key/Cron、MySQL 弱口令 + INTO OUTFILE、Tomcat Manager WAR 部署、ActiveMQ 文件写、Jolokia Logback/Agent、Nacos 认证绕过、Solr 模板注入 RCE、Elasticsearch 未授权、日志投毒 RCE |
| **攻击链编排** | 11 条链路规则自动串联（SQLi→取数、LFI→投毒→RCE、上传→WebShell…），并在发现端口后自动 pivot 到服务级利用 |
| **战利品仓库** | 跨模块共享凭据 / 令牌 / 读取的文件 / Shell / 端点，`--session-out` 导出 JSON，报告里单列一节 |
| **73 个模块** | 检测 + 利用一体化，`--no-exploit` 一键退回纯检测 |
| **原始请求导入** | `-r req.txt` 直接吃 Burp「Copy as raw」，自动还原目标/头/Cookie/body |
| **更快** | `--parallel` 全模块并行（2.7×）；MySQL/Redis 先做端口预检；PoC 组合上限、端点上限均可配 |
| **PoC 引擎** | nuclei 兼容子集，8,600+ 模板（1,700+ 高危 CVE），支持 raw 请求、DSL 匹配器、extractor、payload 模糊测试 |
| **误报治理** | 软 404 相似度校准、弱匹配守卫、跨模块 tag 去重、证据脱敏 |
| **跨平台** | Windows / Linux / macOS 一致，CI 在 3 平台 × 4 个 Python 版本上跑单元测试 + 冒烟扫描 |
| **报告** | JSON / HTML / Markdown / CSV，风险评分 + 等级 + 攻击链 + 战利品 + 逐类修复建议 |

---

## 🚀 快速开始

```bash
git clone https://github.com/huocai250/Webscanner.git
cd Webscanner
pip install -r requirements.txt
pip install flask          # 仅 Web UI 需要

python main.py https://example.com -y
```

最常见的几条：

```bash
# 全量扫描（默认就带利用验证）
python main.py https://example.com -y --html report.html

# 快速模式：跳过端口/目录/暴露/子域名等重型模块
python main.py https://example.com -y --fast

# 只跑 PoC（内置应急集 + 指纹匹配）
python main.py https://example.com -y --poc-only

# 纯检测口径（不发送任何利用请求）
python main.py https://example.com -y --no-exploit

# 只留中高危：低价值模块整块不跑，低等级发现直接丢弃
python main.py https://example.com -y --min-severity high

# 要低危/信息类（默认 medium，low 才会连 INFO 一起收）
python main.py https://example.com -y --min-severity low

# 批量目标
python main.py -f targets.txt --concurrency 5 --html out.html

# 导入 Burp 抓到的原始请求（自动还原目标/头/Cookie/body）
python main.py -r req.txt --scheme https -y

# 被动模块并行 + 导出战利品
python main.py https://example.com -y --parallel --session-out loot.json

# 直接打服务（不经过 Web 入口）
python main.py https://example.com --redis 10.0.0.5:6379 --redis-webroot /var/www/html
python main.py https://example.com --mysql 10.0.0.6:3306 --mysql-webroot /var/www/html

# 图形界面（Windows / Linux / macOS，不需要浏览器）
python main.py --gui

# 自检：模块数 / 规则数 / ORDER·DISPLAY 登记完整性
python main.py --stats

# 结果入库 + 下次续跑 / 对比新增与已修复
python main.py https://example.com -y --db results.db
python main.py https://example.com -y --resume <scan_id> --diff <scan_id>

# SARIF（GitHub Code Scanning）+ OOB 信标
python main.py https://example.com -y --sarif out.sarif --oob-listen 0.0.0.0:8888

# 双账号越权 + 登录会话
python main.py https://example.com -y --auth-a u1:p1 --auth-b u2:p2
python main.py https://example.com -y --login-url https://example.com/login \
  --login-data "user={user}&pass={pass}" --login-user admin --login-pass admin123

# Web UI
python main.py --web      # http://127.0.0.1:5000
```

---

## ⚡ 利用级能力（v13.0 核心）

### 1. Web 层（v12.2 已有，v13 补齐证据落库）

| 能力 | 模块 | 做了什么 | 报告里的证据形态 |
|---|---|---|---|
| **XXE 读文件** | `modules/xxe.py` | 外部实体读 `/etc/passwd`、`/etc/hosts`、`win.ini`、`system32\drivers\etc\hosts`；`php://filter` 取源码；OOB DTD 回连 | `/etc/passwd` 前几行 |
| **SSRF 打云 / 内网** | `modules/ssrf.py` | AWS 实例元数据 + IAM 凭据、GCP、Azure、阿里云 `100.100.100.200`、腾讯云、`file://` 读文件；内网 10 个端口探测 + banner 识别；`gopher://` 打内网 Redis | `ami-id`、`/etc/passwd` 片段、`redis_version` |
| **SQLi 取数** | `modules/sqli.py` | UNION 列数探测 → 标记定位回显列 → 取 `version()/database()/user()` → `information_schema` 枚举库表 | `version=5.7.44 db=testdb user=root@localhost`、表名列表 |
| **JWT 爆破与伪造** | `modules/jwt_check.py` | 内置 40 条弱密钥 + `--jwt-wordlist`；破解后重签提权/延期 token，在「未认证返回 401/403」的端点重放；`alg=none` 无签名伪造 | `secret='secret'`、`/me 401 → 200` |
| **命令执行** | `modules/lfi.py` | 标记包裹执行 `--exploit-cmd`（默认 `id`）抓真实回显；无回显时 `sleep` / `ping -n` 时延盲注 | `uid=0(root) gid=0(root)` |
| **文件上传** | `modules/upload.py` | 8 种扩展名变体（`.php`/`.php.jpg`/`.phtml`/`.pHp`/`.php5`/`.php.`/`.jsp`/`.htaccess`）上传后回读，WebShell 可执行即确认 | 上传路径 + 执行回显标记 |
| **日志投毒 RCE** | `modules/logpoison.py` | 向 UA / Referer / XFF 写 PHP 代码，再用 LFI 依次包含 apache/nginx/`/proc/self/environ`/xampp/iis 日志 | 日志内容 + 代码回显 |
| **载荷生成** | `modules/payloads.py` | `--gen-payload java/php/python/dotnet/gopher-redis/gopher-cron`，生成反序列化链 / Redis 写 shell / 写 crontab | 直接打印载荷，不扫描 |

### 2. 服务层（v13 新增）

| 能力 | 模块 | 做了什么 | 报告里的证据形态 |
|---|---|---|---|
| **Redis 未授权** | `modules/redis_exploit.py` | 纯 Python RESP；`INFO` 取证 → `CONFIG SET dir/dbfilename` + `SET` + `SAVE` 写证明文件 → `--redis-webroot` 写 WebShell / `--redis-ssh-key` 写 `authorized_keys` / `--redis-cron` 写 crontab；**写完自动还原配置并删 key** | `redis_version:6.2.6`、`http://host/wvs_xxx.php?c=id` 回显 |
| **MySQL 弱口令** | `modules/mysql_exploit.py` | 手写 MySQL 协议（`mysql_native_password` + `caching_sha2_password` fast/full auth），5×14 字典并行爆破；登录后取版本/当前用户/`LOAD_FILE` 读文件/`INTO OUTFILE` 写 Shell/枚举库表 | `version=5.7.44 current_user=root@localhost`、读到的 `/etc/passwd` |
| **Tomcat Manager** | `modules/tomcat_exploit.py` | 9 组默认口令；成功即内存生成 WAR（含 JSP shell）→ `PUT /manager/text/deploy` 部署 → 回读执行 `id` | `uid=0(root)` + 部署路径 |
| **ActiveMQ 文件写** | `modules/activemq_exploit.py` | `PUT /fileserver/x.jsp` → `MOVE` 把文件挪进 `admin/` → 访问执行 | shell URL + 回显 |
| **Jolokia** | `modules/jolokia_exploit.py` | `/jolokia/list` MBean 枚举；`logback` `reloadByURL` 加载远程配置；`jvmtiAgentLoad` 加载 agent jar（`--jolokia-agent`） | MBean 列表 / 加载结果 |
| **Nacos** | `modules/nacos_exploit.py` | `CVE-2021-29441`（`User-Agent: Nacos-Server` 绕过鉴权建用户）→ 登录拿 token → 批量导出配置中心的 `dataId` | `create user ok`、配置内容片段 |
| **Solr 模板注入** | `modules/solr_exploit.py` | `CVE-2019-17558`：开 `params.resource.loader.enabled` → `s=${7*7}` 判定 → `ProcessBuilder` 执行命令 | `49`、命令回显 |
| **Elasticsearch 未授权** | `modules/es_exploit.py` | `/_cat/indices` 列索引 → 抽样 `_search`（脱敏）→ `PUT /_wvs_*/_doc/1` 验证可写后删除 | 索引名列表、样例文档 |
| **攻击链 pivot** | `core/chains.py` | 端口扫描发现 `6379/6380` 且没有 Redis 结论时，自动把该端口加进 Redis 模块再跑一轮 | 链条最后一环出现 `Redis 未授权` |

```bash
python main.py https://target -y                                   # 默认全开
python main.py https://target -y --exploit-cmd "cat /etc/shadow"   # 换验证命令
python main.py https://target -y --jwt-wordlist rockyou.txt        # 换 JWT 字典
python main.py https://target -y --dump-limit 50                   # 多取几行表名
python main.py https://target -y --upload-probe-only               # 只认表单不落地文件
python main.py https://target --redis 10.0.0.5:6379 --redis-ssh-key ~/.ssh/id_rsa.pub
python main.py https://target --mysql 10.0.0.6 --mysql-users root,admin --mysql-passwords 123456,root
python main.py -h --gen-payload gopher-cron --gen-host 10.0.0.5    # 只生成载荷
```

关闭方式：`--no-exploit`（或配置 `exploit = false`）。OOB 类检测（Log4Shell / SSRF 回连）需要
`--canary your.collaborator.net` 才能观测；占位域下仍会注入标记，但只报 INFO。

### 3. 攻击链与战利品

`core/chains.py` 有 11 条链路规则，命中即串成一条完整路径，报告里单独成节：

```
[CRITICAL] 上传 → WebShell → 命令执行
  → 识别 multipart 上传表单
  → 尝试 .php/.phtml/.php.jpg 等 8 种扩展名
  → 读回上传路径命中标记 wvs49ok
  → 以 ?c=id 执行系统命令
  证据: 上传 WebShell 并执行成功（wvs.php）
```

`--session-out loot.json` 导出跨模块汇总的战利品：凭据、令牌、读取的文件、Shell、端点。
终端与 HTML 报告里同样有「战利品」小节。

---

## 🧩 模块总览（80 个）

| 分组 | 模块 |
|---|---|
| **信息收集与指纹** | 爬虫、信息收集、指纹识别（98 条规则）、版本漏洞提示、robots/sitemap/well-known 情报、WebSocket 端点发现、子域名枚举（含泛解析过滤）、子域名接管指纹 |
| **配置与传输** | 安全头、安全头策略深度（Referrer/Permissions/COOP/CORP）、SSL/TLS、CSP 深度评估、Cookie 深度分析、配置错误、前端安全、HTTP 方法、动词篡改/WebDAV、Host 头注入、CORS、CORS 高级绕过、CSRF、OAuth/OIDC、会话固定、敏感页缓存 |
| **信息泄露** | 敏感信息、全站 PII/密钥深扫、JS 密钥/端点、敏感路径暴露（747 条路径）、源码泄露、调试端点、反序列化指示、模板签名库、API 文档发现、CMS 专项 |
| **注入与漏洞** | SQL 注入（报错/布尔/时间/UNION 取数）、NoSQL、LDAP、XPath、XSS/SSTI、DOM XSS 静态分析、SSI 注入、EL/OGNL 表达式注入、LFI/命令注入、PHP 包装器、路径穿越、XXE、SSRF、CRLF 注入、邮件头注入、CSV 公式注入、HPP、原型链污染、开放重定向、缓存投毒、缓存欺骗、Log4Shell、日志投毒、JWT、GraphQL（含深度/DoS 面） |
| **主动扫描** | 端口扫描（66 端口，30 个高危 + 带内验证）、目录枚举、文件上传 |
| **服务级利用（v13）** | Redis 未授权、MySQL 弱口令、Tomcat Manager、ActiveMQ 文件写、Jolokia、Nacos、Solr 模板注入、Elasticsearch 未授权 |
| **v14 新增** | API 规范驱动测试（Swagger/OpenAPI）、双账号越权对比、Docker Engine 未授权、K8s（kubelet + apiserver）、SSH 弱口令、SMB 弱口令、凭据复用 |
| **PoC 引擎** | nuclei 兼容子集 + 8,600 模板 + 软 404 弱匹配守卫 + raw 多请求 |

> 重型模块（`exposure` / `ports` / `dirbust` / `subdomain`）请求量较大，用 `--fast`、
> `--skip <模块>` 或 `--max-requests N` 控制开销。启动时会显示实际加载的规则总量（10000+）。

---

## 🎯 PoC 自动化验证

**引擎** `core/poc_engine.py`（nuclei 兼容子集）：

- `http:` 模板：`method` / `path` / `paths` / `raw`（含列表）/ `headers` / `body`
- 变量与 helper：`{{BaseURL}}`、`{{Hostname}}`、`{{randstr}}`、`{{base64()}}`、`{{hex_decode()}}`、`{{url_encode()}}` 等
- DSL 匹配器（`contains()`、`len()`、`regex()`、`to_lower()` …，白名单求值，不执行任意代码）
- extractor：`regex` / `word` / `kval` / `json`，`internal: true` 可跨请求传变量
- payload 模糊测试：`batteringram` / `pitchfork` / `clusterbomb`，单模板上限 500 组合
- `req-condition`、`stop-at-first-match`、cookie 复用控制、redirects 控制
- 不支持的模板类型（`race`、`code`、`javascript`、`network` 等）显式统计跳过，不会静默当成「未检出」
- 预构建索引 `pocs/index.json`（8,600+ 模板秒级加载），`tools/build_poc_index.py` 可重建

```bash
python main.py https://example.com --poc-only
python main.py https://example.com --poc-all --rate 20 --max-requests 5000
python main.py https://example.com --poc-tags cve,rce --poc-severity critical,high
python main.py https://example.com --poc wvs-log4shell-cve-2021-44228
python main.py --list-pocs --poc-tags thinkphp
python main.py https://example.com --pocs my_pocs
```

**模板库**：8,571 个来自 [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)（MIT，见
`pocs/nuclei/LICENSE.md`），已剔除口令爆破 / 用户枚举 / 令牌喷洒类；29 个中文应急模板
（`pocs/builtin/`）覆盖 Log4Shell、Spring4Shell、Shiro、Struts2、ThinkPHP、Fastjson、WebLogic、
Confluence、Actuator、Swagger、Nacos、Druid 等。

---

## 📄 模板签名引擎（加规则不用改代码）

`templates/` 下新增一个 YAML 就是一条规则：

```yaml
id: git-config-exposure
info:
  name: Git 配置文件暴露
  severity: medium
  category: 敏感信息泄露
requests:
  - path: /.git/config
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["[core]", "repositoryformatversion"]
        condition: or
```

`--templates DIR` 追加目录。引擎只做「请求 + 声明式匹配」；`type: status` / `size` 这类弱匹配器
在软 404 页面上会被自动忽略（避免「全站 200」的目标刷出一片假阳性）。

---

## 🛠 CLI 参数

| 分组 | 参数 |
|---|---|
| 目标 | `<target>`、`-f/--targets`、`--concurrency` |
| 网络 | `-t/--threads`、`--timeout`、`--retries`、`--proxy`、`--verify-ssl`、`--random-agent`、`--cookie`、`--header` |
| 频率 | `--delay`、`--jitter`、`--rate`、`--max-requests` |
| 爬虫 | `--no-crawl`、`--max-urls`、`--max-depth` |
| 作用域 | `--scope`、`--passive` |
| 利用 | `--no-exploit`、`--exploit-cmd`、`--jwt-wordlist`、`--dump-limit`、`--upload-probe-only` |
| 报告门槛 | `--min-severity {low,medium,high,critical}`（默认 `medium`）、`--no-http-capture`（不挂报文） |
| 服务级利用 | `--redis`、`--redis-webroot`、`--redis-ssh-key`、`--redis-cron`、`--mysql`、`--mysql-users`、`--mysql-passwords`、`--mysql-webroot`、`--jolokia-agent` |
| PoC | `--poc`、`--poc-tags`、`--poc-severity`、`--poc-all`、`--poc-only`、`--pocs`、`--list-pocs` |
| 输出 | `-o/--output`、`--html`、`--md`、`--csv`、`--log`、`--auto-report`、`--session-out`、`-q`、`--no-color` |
| 模块控制 | `--skip`、`--fast`、`--templates`、`--plugins`、`--wordlist`、`--subdomain-wordlist` |
| 运行模式 | `-y/--yes`、`--config`、`--web`、`--gui`、`-V/--version`、`--parallel`、`--parallel-workers`、`--no-chains`、`-r/--input-request`、`--scheme` |
| 规模上限 | `--max-combos`（0=不限）、`--max-endpoints`、`--max-requests`、`--webroot`（可重复） |
| 图形/自检 | `--gui`、`--stats` |
| 认证与会话 | `--auth-a`、`--auth-b`、`--login-url`、`--login-data`、`--login-user`、`--login-pass`、`--login-token-regex` |
| 结果库 | `--db`、`--resume`、`--diff` |
| 报告与隐私 | `--sarif`、`--redact`、`--no-redact` |
| 平台能力 | `--render`、`--oob-server`、`--oob-listen`、`--broker`、`--worker`、`--enqueue` |
| 扩展 | `--new-module NAME` |
| 载荷生成 | `--gen-payload`、`--gen-cmd`、`--gen-chain`、`--gen-host`、`--gen-port` |

完整说明 `python main.py -h`。

---

## 📊 输出

- **终端**：按严重级着色分组，带风险评分与等级（≥60 严重 / ≥30 高危 / ≥10 中危）
- **JSON**：`-o out.json`，含 `meta`（版本、目标、耗时、请求数、评分）+ `findings`（每条带 `evidence`、`confidence`、`remediation`）
- **HTML**：`--html report.html`，单文件、可直接发客户，含环形风险仪表与逐类修复建议
- **Markdown / CSV**：`--md` / `--csv`（CSV 为 `utf-8-sig`，Excel 直接打开不乱码）
- **SARIF 2.1.0**：`--sarif out.sarif`，每条结果带 `ruleId`、`level`、OWASP 标签与证据（默认脱敏）

报告里的同类同证据项会先聚合再展开（`aggregated`）：30 个页面都缺 CSP 只得到一条「3 个地址」，而不是 30 条噪音。

评分口径：`CRITICAL 25 / HIGH 12 / MEDIUM 4 / LOW 1 / INFO 0`，同类别封顶 30 分，
「安全头缺失 / 信息泄露」这类配置项再打 0.25 折，避免一片低危把头号漏洞淹没。

---

## 🖥 Web UI

```bash
python main.py --web                     # http://127.0.0.1:5000
WVS_HOST=0.0.0.0 WVS_PORT=8080 python main.py --web
WVS_TOKEN=your-token python main.py --web   # 开启鉴权（X-Auth-Token 或 ?token=）
```

SSE 实时进度、在线查看结果、扫描完成后生成 HTML 报告链接。默认只监听 `127.0.0.1`。

---

## 🔌 扩展

```bash
# 自定义模板 + 插件
python main.py https://example.com --templates my_templates --plugins plugins

# 配置文件集中管理
cp scanner.cfg.example scanner.cfg
python main.py https://example.com --config scanner.cfg
```

插件：`plugins/` 下放一个 `BaseScanner` 子类，`--plugins DIR` 热加载。

---

## 🧪 质量

```bash
python -m pytest tests -q          # 88 passed
python -m compileall -q core modules utils webui main.py
```

CI（`.github/workflows/ci.yml`）：Ubuntu / macOS / Windows × Python 3.10 / 3.12 / 3.13 / 3.14，
每个 job 跑 `compileall` + 单元测试 + 本地静态站点冒烟扫描（断言报告结构）。

---

## 📁 目录结构

```
core/      引擎、配置、结果、PoC 引擎、模板引擎、评分、批量、插件加载、攻击链、战利品仓库、原始请求解析
modules/   80 个模块（每个文件一个类，继承 BaseScanner，由 registry 自动发现）
pocs/      8600+ PoC 模板 + index.json 预构建索引
templates/ 内置 YAML 签名模板
utils/     HTTP 解析、限速、报告渲染
gui/       Tkinter 桌面界面（跨平台）
webui/     Flask 界面（SSE）
tests/     单元测试
tools/     PoC 索引构建等工具
```

---

## 📝 更新日志

完整历史见 [CHANGELOG.md](CHANGELOG.md)。近期：

- **v14.1.0** — `--parallel` 全模块并行、PoC `req-condition` 下标匹配、上传落点发现升级、Redis/MySQL 多 Web 根 + `general_log` 兜底、硬上限全部可配
- **v14.0.0** — 图形界面（Tkinter）、模块自注册 + `--stats`、分类常量化与 OWASP 映射、结果库/`--resume`/`--diff`、SARIF + 证据脱敏、聚合报告、OOB 回连确认、Swagger 驱动与双账号越权、Docker/K8s/SSH/SMB/凭据复用、`--render`/`--broker`/`--new-module`，模块 80 个
- **v13.0.0** — 新增 9 个服务级利用模块（Redis / MySQL / Tomcat / ActiveMQ / Jolokia / Nacos / Solr / ES / 日志投毒）、攻击链编排与 pivot、战利品仓库、原始请求导入、被动并行，全量扫描 159s → 14s
- **v12.2.0** — 恢复利用级能力（XXE / SSRF / SQLi 取数 / JWT 爆破 / 命令执行 / 上传 / 载荷生成），修 5 个实测 bug
- **v12.1.0** — 误报治理、评分标定、PoC 引擎导出与跨平台编码修复
- **v12.0.1** — PoC 自动化验证引擎 + 8600+ 内置模板

---

## ⚠️ 免责声明

本工具仅供**授权**的安全测试与教育研究。使用者须确保已获得目标系统所有者的**书面授权**，
并自行承担使用后果。任何未经授权的扫描或攻击均属违法，开发者不对滥用行为负责。
