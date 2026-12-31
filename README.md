# WebVulnScanner

<p align="center">
  <strong>全功能 Web 漏洞扫描工具：检测、验证、攻击链编排与报告交付</strong>
</p>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/version-v14.8.0-blue">
  <img alt="Python" src="https://img.shields.io/badge/python-%3E%3D3.10-blue">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-green">
  <img alt="Modules" src="https://img.shields.io/badge/modules-90-orange">
  <img alt="PoC Templates" src="https://img.shields.io/badge/PoC%20templates-11908-red">
</p>

> **仅供授权渗透测试与安全研究使用。** 未经目标系统所有者书面授权，不得对任何系统进行扫描或验证。

WebVulnScanner 面向授权安全测试场景，将资产与指纹识别、漏洞检测、PoC 自动化验证、服务级检查、攻击链组装和报告生成整合在同一套工具中。扫描结论尽量附带可复现的请求、响应与证据，便于复核、修复和交付。

当前版本：**v14.8.0**  
作者：火柴（[huocai250](https://github.com/huocai250)）

[English README](README.en.md)

---

## 目录

- [功能特性](#功能特性)
- [安装](#安装)
- [快速开始](#快速开始)
- [常用参数](#常用参数)
- [模块概览](#模块概览)
- [报告格式](#报告格式)
- [GUI 与 Web UI](#gui-与-web-ui)
- [PoC 模板](#poc-模板)
- [配置与扩展](#配置与扩展)
- [目录结构](#目录结构)
- [开发与测试](#开发与测试)
- [更新日志](#更新日志)
- [免责声明](#免责声明)

---

## 功能特性

| 能力 | 说明 |
|---|---|
| **90 个扫描模块** | 覆盖信息收集、指纹识别、WAF 识别、配置与传输安全、信息泄露、注入、跨站、文件与路径、API、认证授权及常见服务风险；其中 36 个为被动模块 |
| **8,595 个 PoC 模板** | 内置 29 个中文应急模板与 8,566 个 nuclei 兼容模板，支持按 ID、标签和严重等级筛选 |
| **证据化结论** | 发现默认附带请求与响应报文、证据、置信度和修复建议，减少只有“疑似”结论的情况 |
| **攻击链编排** | 11 条链路规则可将相关发现串联为完整路径，并支持发现服务后自动 pivot 到对应检查 |
| **误报治理** | 软 404 校准、基线签名、弱匹配守卫、匿名对照、跨模块去重和同类发现聚合 |
| **多种运行模式** | 命令行、Tkinter 图形界面、Flask Web UI、批量扫描、被动模式、纯检测模式和分布式队列 |
| **会话与授权测试** | 支持 Cookie、自定义请求头、表单登录会话维持、双账号越权对比和 Burp 原始请求导入 |
| **结果管理** | SQLite 结果库、断点续扫、增量扫描、历史扫描续跑、两次扫描差异对比（新增与已修复） |
| **资产与效率** | 资产发现（子域名、证书透明日志、端口并发探测）、代理池轮换、请求重放、字典管理、误报标记学习 |
| **交付与联动** | 多语言报告、报告与证据一键打包交付、Burp 流量导入与发现导出、持续监控重扫、Webhook 通知（钉钉/飞书/通用） |
| **多格式报告** | JSON、HTML、Markdown、CSV、PDF、SARIF 2.1.0，支持报告标题与机构名定制 |
| **可扩展** | YAML 签名模板、自定义 YAML 规则、自定义 PoC、Python 插件与插件市场、模块脚手架和配置文件 |

### v14.8.0 更新重点

- 子域名自动递归扫描 `--recursive-subdomains`：存活子域自动作为新目标跑完整流程，深度/上限可控，passive 不递归
- PoC 模板增至 **11904** 个：同步 nuclei 新增模板，新增 PaperCut / SonicWall SMA1000 / Movable Type / ActiveMQ / HestiaCP 版本检测
- PoC 索引重建补漏 28 个模板

### v14.7.0 更新重点

- PoC 模板同步 nuclei-templates 最新版：8595 → **11862** 个，2026 年 CVE 模板增至 856 个
- 新增 Proxmox VE CVE-2026-157312 指纹/版本检测（VE 7/8 无修复包分支命中提示）
- `-t/--threads` 取消 256 上限，连接池随线程数放大
- 防御侧 16 项升级：误报库默认套用、置信度按证据分级、响应体上限、请求预算尝试计数、429 退避熔断、模块超时、缓存 TTL、爬虫 URL 规范化、回归陷阱场景扩至 10 个

### v14.6.0 更新重点

- 真实场景回归与误报量化：内置 5 场景自动回归，检出率/误报率量化输出，带门禁阈值。
- 模板按指纹预筛选（`--poc-prefilter`）：先指纹识别只跑匹配的 PoC 模板，大幅提速。
- headless 模板执行器（`--headless`）：Playwright 可选依赖，跑 headless 类模板，未装优雅跳过。
- 扫描对比报告（`--diff-reports`）：两次扫描新增/已修复/持续三分类对比。
- pip 命令入口：`pip install -e .` 后直接用 `webscanner` 命令；发布自动化（打 tag 自动打包发 Release）。
- GraphQL/JWT 检测面扩充，模块总数增至 90 个；Web UI 队列可视化、结果筛选与报告预览。
- 插件市场做实：AST 审查加固、版本比较与统一 API；英文 README 与代码拆分。

完整变更见 [CHANGELOG.md](CHANGELOG.md)。

---

## 安装

### 环境要求

- Python **3.10 或更高版本**
- Windows、Linux 或 macOS
- 基础依赖：`requests`、`urllib3`、`PyYAML`

### 从源码安装

```bash
git clone https://github.com/huocai250/Webscanner.git
cd Webscanner

python -m venv .venv
# Windows PowerShell:
# .venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements.txt
```

### 从 Release 安装

在 [Releases](https://github.com/huocai250/Webscanner/releases) 下载对应版本的压缩包，解压后安装依赖：

```bash
pip install -r requirements.txt
python main.py --version
```

### 可选依赖

```bash
# Web UI
pip install flask

# 无头浏览器渲染爬虫（--render）
pip install playwright
playwright install chromium

# 开发与测试
pip install pytest
```

验证安装：

```bash
python main.py --version
python main.py --stats
```

`--stats` 会输出模块数、规则数、分类数、攻击链数量及模块登记完整性。

---

## 快速开始

> 以下命令中的目标仅为占位示例。实际使用时，请替换为你已获得书面授权测试的目标。

### 基础扫描

```bash
python main.py https://example.com -y
```

`-y` 表示跳过交互式授权确认，适合自动化环境；首次使用时建议不加该参数，确认授权范围后再继续。

### 生成报告

```bash
# 同时生成 HTML、JSON 和 PDF 报告
python main.py https://example.com -y \
  --html report.html \
  -o report.json \
  --pdf report.pdf
```

### 常用扫描方式

```bash
# 快速模式：跳过端口、目录、子域名等重型模块
python main.py https://example.com -y --fast

# 被动模式：只进行非侵入式检测
python main.py https://example.com -y --passive

# 纯检测模式：关闭利用级验证
python main.py https://example.com -y --no-exploit

# 子域递归：存活子域名自动作为新目标全流程扫描（默认 1 层、最多 50 个）
python main.py https://example.com -y --recursive-subdomains
python main.py https://example.com -y --recursive-subdomains --recursive-depth 2 --recursive-max 20

# 只保留高危及以上发现
python main.py https://example.com -y --min-severity high

# 只运行 PoC 扫描
python main.py https://example.com -y --poc-only

# 批量扫描：targets.txt 每行一个目标
python main.py -f targets.txt --concurrency 5 --html report.html

# 导入 Burp 原始请求
python main.py -r request.txt --scheme https -y

# 带登录态扫描
python main.py https://example.com -y --cookie "session=YOUR_SESSION"

# 双账号越权对比
python main.py https://example.com -y \
  --auth-a "session=ACCOUNT_A" \
  --auth-b "session=ACCOUNT_B"

# 结果入库，并与历史扫描对比
python main.py https://example.com -y --db results.db
python main.py https://example.com -y --resume <SCAN_ID> --diff <SCAN_ID>
```

### 限制扫描范围与速率

授权测试时建议明确作用域并控制请求速率，避免影响目标业务：

```bash
python main.py https://example.com -y \
  --scope example.com \
  --rate 20 \
  --max-requests 5000 \
  --threads 10
```

---

## 常用参数

完整参数说明：

```bash
python main.py -h
```

### 目标与运行模式

| 参数 | 说明 |
|---|---|
| `<target>` | 目标 URL；裸域名会自动补全协议 |
| `-f, --targets FILE` | 批量目标文件，每行一个目标 |
| `--concurrency N` | 批量扫描并发目标数，默认 3 |
| `-r, --input-request FILE` | 导入 Burp 原始 HTTP 请求 |
| `--scheme {http,https}` | 配合原始请求导入指定协议 |
| `--config FILE` | 从配置文件读取默认参数 |
| `-y, --yes` | 跳过授权确认 |
| `--gui` | 启动图形界面 |
| `--web` | 启动 Web UI |
| `--stats` | 输出模块与规则自检信息 |
| `-V, --version` | 显示版本号 |

### 网络、爬虫与作用域

| 参数 | 说明 |
|---|---|
| `-t, --threads N` | 并发线程数，默认 10，无上限 |
| `--timeout SECONDS` | 请求超时，默认 10 秒 |
| `--retries N` | 失败重试次数，默认 2 |
| `--cookie COOKIE` | 指定 Cookie |
| `--header K:V` | 自定义请求头，可多次使用 |
| `--proxy URL` | 指定 HTTP/HTTPS 代理 |
| `--verify-ssl` | 校验 TLS 证书 |
| `--random-agent` | 每请求随机 User-Agent |
| `--delay SECONDS` | 每请求延迟 |
| `--jitter SECONDS` | 附加随机抖动 |
| `--rate N` | 全局最大请求数/秒，0 表示不限 |
| `--max-requests N` | 请求总预算上限，0 表示不限 |
| `--no-crawl` | 禁用爬虫 |
| `--max-urls N` | 最多爬取页面数，默认 100 |
| `--max-depth N` | 爬取深度，默认 2 |
| `--scope HOST` | 允许扫描的主机或 `host:port`，可多次使用 |
| `--passive` | 被动模式，只做非侵入式检测 |

### 模块与检测控制

| 参数 | 说明 |
|---|---|
| `--fast` | 快速模式，跳过重型模块 |
| `--skip MODULE` | 跳过指定模块，可多次使用 |
| `--parallel` | 被动模块并行执行 |
| `--parallel-workers N` | 并行模块数，默认 6 |
| `--no-exploit` | 关闭利用级验证，保留纯检测 |
| `--recursive-subdomains` | 存活子域名自动递归全流程扫描（passive 下不递归，遵守 `--no-exploit`/`--redact`，显式 `--scope` 时不越界） |
| `--recursive-depth N` | 子域递归层数，默认 1，最大 5 |
| `--recursive-max N` | 递归子目标总数上限，默认 50 |
| `--min-severity LEVEL` | 只保留指定等级及以上发现：`low`、`medium`、`high`、`critical`；默认 `medium` |
| `--no-http-capture` | 不在发现中附带请求/响应报文 |
| `--no-chains` | 关闭攻击链组装与 pivot |
| `--canary DOMAIN` | 带外探测使用的可控域名 |
| `--oob-listen ADDR` | 启动本地 OOB 信标监听 |
| `--oob-server URL` | 使用 interactsh 兼容服务端 |

### PoC 参数

| 参数 | 说明 |
|---|---|
| `--poc-only` | 只运行 PoC 扫描 |
| `--poc-all` | 执行全部 PoC 模板 |
| `--poc ID\|TAG` | 只运行指定 PoC ID 或标签 |
| `--poc-tags TAGS` | 按标签筛选，如 `cve,rce,panel` |
| `--poc-severity LEVELS` | 按严重等级筛选，如 `critical,high` |
| `--pocs DIR` | 追加自定义 PoC 模板目录，可多次使用 |
| `--list-pocs` | 列出模板库清单 |
| `--update-pocs` | 增量更新上游模板库并重建索引 |

### 输出参数

| 参数 | 说明 |
|---|---|
| `-o, --output FILE` | JSON 报告 |
| `--html FILE` | HTML 报告 |
| `--md FILE` | Markdown 报告 |
| `--csv FILE` | CSV 报告 |
| `--pdf FILE` | PDF 报告 |
| `--sarif FILE` | SARIF 2.1.0 报告 |
| `--report-title TITLE` | 自定义 HTML/PDF 报告标题 |
| `--report-org ORG` | 自定义报告机构名 |
| `--auto-report` | 未指定输出时自动保存 HTML |
| `--session-out FILE` | 导出跨模块汇总的会话与证据数据 |
| `--redact` | 对报告证据脱敏；默认不脱敏 |
| `--log FILE` | 保存运行日志 |
| `-q, --quiet` | 静默模式，仅输出漏洞与警告 |
| `--no-color` | 关闭终端彩色输出 |

---

## 模块概览

工具当前包含 **88 个模块**和 **10,759 条规则/签名**。模块由注册表自动发现，可通过 `--stats` 查看登记状态，通过 `--skip` 跳过不需要的模块。

| 分组 | 主要能力 |
|---|---|
| **信息收集与指纹** | 爬虫、站点信息、指纹识别、WAF 识别、版本风险提示、robots/sitemap/well-known、WebSocket 端点、子域名枚举与接管检查、资产发现 |
| **配置与传输安全** | 安全响应头、CSP、Cookie、SSL/TLS、HTTP 方法、Host 头、CORS、CSRF、OAuth/OIDC、会话与缓存策略 |
| **信息泄露** | 敏感路径、备份文件、源码与调试端点、JS 密钥与接口、PII/密钥深扫、API 文档、CMS 专项、反序列化指示 |
| **注入与应用漏洞** | SQL/NoSQL/LDAP/XPath 注入、XSS、DOM XSS、SSTI、SSI、表达式注入、LFI、路径穿越、XXE、SSRF、CRLF、原型链污染、开放重定向、缓存投毒与欺骗、GraphQL、JWT 等 |
| **主动扫描** | 端口与服务识别、目录枚举、文件上传检查、模板签名匹配 |
| **API 与授权** | Swagger/OpenAPI 导入测参、未授权访问检查、双账号越权对比、OAuth 配置检查、批量赋值、速率限制、参数污染、HTTP 请求走私探测 |
| **服务级检查** | Redis、MySQL、Tomcat、ActiveMQ、Jolokia、Nacos、Solr、Elasticsearch、Docker、Kubernetes、SSH、SMB 与凭据复用 |
| **PoC 引擎** | nuclei 兼容模板执行、DSL 匹配、信息提取、payload 组合、软 404 弱匹配守卫 |
| **攻击链** | 将相关发现组装为完整路径，并在条件满足时自动扩展到关联服务检查 |

> 重型模块请求量较大。目标规模较大或业务敏感时，建议使用 `--fast`、`--skip`、`--rate` 和 `--max-requests` 控制开销。

---

## 报告格式

| 格式 | 参数 | 用途 |
|---|---|---|
| 终端 | 默认 | 按严重等级分组展示风险评分、发现和摘要 |
| JSON | `-o report.json` | 程序化处理、二次分析与系统集成 |
| HTML | `--html report.html` | 单文件可视化报告，适合交付与复核 |
| Markdown | `--md report.md` | 文档归档、工单与知识库 |
| CSV | `--csv report.csv` | 表格筛选与批量跟踪；使用 `utf-8-sig`，Excel 可直接打开 |
| PDF | `--pdf report.pdf` | 正式交付；零额外依赖，支持中文 |
| SARIF | `--sarif report.sarif` | GitHub Code Scanning、DefectDojo 等平台集成 |

报告通常包含：

- 目标、版本、耗时、请求数与风险评分；
- 按严重等级聚合的发现；
- 每条发现的分类、URL、证据、置信度和修复建议；
- 请求与响应报文；
- 攻击链与跨模块汇总信息。

### 脱敏说明

报告**默认不脱敏**，以便授权测试人员完整复现问题。需要对外交付或上传第三方平台时，请使用：

```bash
python main.py https://example.com -y --html report.html --redact
```

`--redact` 会处理 Authorization、Cookie、密码、令牌等敏感证据。即使启用脱敏，交付前仍应人工检查报告内容。

---

## GUI 与 Web UI

### 图形界面

```bash
python main.py --gui
```

GUI 基于 Tkinter，Windows、Linux 和 macOS 使用同一套代码，无需浏览器。主要功能包括：

- 单目标与多目标输入，支持粘贴、导入 TXT 和导入 Burp 原始请求；
- Cookie 与额外请求头配置；
- 扫描强度、检测选项和 PoC 设置；
- 多目标并发扫描（2–16 路）；
- 结果与日志分区展示；
- 双击结果查看左右分栏的 HTTP 请求与响应；
- 导出 HTML、JSON、Markdown、CSV、PDF 等报告。

### Web UI

Web UI 需要先安装 Flask：

```bash
pip install flask
python main.py --web
```

默认访问地址：<http://127.0.0.1:5000>

可通过环境变量调整监听地址、端口和访问令牌：

```bash
WVS_HOST=0.0.0.0 WVS_PORT=8080 python main.py --web
WVS_TOKEN=your-token python main.py --web
```

Web UI 支持实时进度、在线查看结果和扫描完成后的 HTML 报告。默认只监听本机地址；如需对外提供服务，请设置访问令牌并部署在可信网络中。

---

## PoC 模板

### 模板库组成

| 来源 | 数量 | 说明 |
|---|---:|---|
| 内置应急模板 | 29 | 覆盖常见中文应急与高频组件风险 |
| nuclei 兼容模板 | 8,566 | 来自 nuclei-templates，已移除口令爆破、用户枚举和令牌喷洒类模板 |
| **合计** | **8,595** | 全部可运行模板均已通过 lint 校验 |

严重等级分布：Critical 1,709、High 2,122、Medium 2,160、Low 452、Info 2,152。

另有 5 个非 HTTP 模板保存在 `pocs/unsupported/`，当前引擎不会执行，也不会计入可运行模板数。

### 使用示例

```bash
# 默认：内置应急集 + 与指纹匹配的模板
python main.py https://example.com -y

# 只跑 PoC
python main.py https://example.com -y --poc-only

# 按标签和严重等级筛选
python main.py https://example.com -y \
  --poc-tags cve,rce \
  --poc-severity critical,high

# 指定单个模板
python main.py https://example.com -y --poc <TEMPLATE_ID>

# 查看模板清单
python main.py --list-pocs --poc-tags thinkphp

# 执行全部模板（请求量较大，建议同时限速）
python main.py https://example.com -y --poc-all --rate 20 --max-requests 5000
```

### 模板维护

```bash
# 校验模板字段、匹配器与正则
python tools/poc_lint.py

# 增量同步上游模板并重建索引
python main.py --update-pocs

# 重建分片索引
python tools/build_poc_index.py
```

增量更新支持本地补丁保留：本地对模板的修正会记录在 `pocs/local-patches.json` 中；上游变更时尝试三方合并，发生同位置冲突时会保留本地版本并报告冲突，避免静默覆盖。

插件与模板开发说明见 [docs/plugin-dev.md](docs/plugin-dev.md)。

---

## 配置与扩展

### 配置文件

复制示例配置后按需修改：

```bash
cp scanner.cfg.example scanner.cfg
python main.py https://example.com --config scanner.cfg
```

命令行参数优先级高于配置文件。配置文件可管理线程、超时、限速、爬虫、代理、作用域、PoC 筛选、被动模式、字典和插件目录等默认项。

### YAML 签名模板

`templates/` 下的 YAML 文件会被自动加载；也可通过 `--templates DIR` 追加目录：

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

### Python 插件

插件放在 `plugins/` 目录中，继承 `BaseScanner` 后即可被发现；也可指定外部插件目录：

```bash
python main.py https://example.com --plugins plugins
```

生成新模块脚手架：

```bash
python main.py --new-module my_check
```

开发规范、模块生命周期和模板格式见 [docs/plugin-dev.md](docs/plugin-dev.md)。

### 分布式队列

工具支持通过 Redis 队列分发批量任务：

```bash
# 投递目标
python main.py --broker redis://127.0.0.1:6379/0 --enqueue targets.txt

# 启动 worker
python main.py --broker redis://127.0.0.1:6379/0 --worker
```

分布式部署前请确保队列服务仅在可信网络中开放，并对目标范围和请求速率进行统一控制。

---

## 目录结构

```text
Webscanner/
├── core/                 # 扫描引擎、配置、结果、PoC/模板引擎、攻击链与插件加载
├── modules/              # 80 个扫描模块
├── pocs/                 # PoC 模板、索引、本地补丁记录与不支持模板
│   ├── builtin/          # 内置应急模板
│   ├── nuclei/           # nuclei 兼容模板
│   ├── index/            # 分片索引
│   └── unsupported/      # 当前引擎不支持的非 HTTP 模板
├── templates/            # 内置 YAML 签名模板
├── gui/                  # Tkinter 图形界面
├── webui/                # Flask Web UI
├── utils/                # HTTP、限速与报告渲染工具
├── tools/                # 模板校验、增量更新与索引构建工具
├── plugins/              # 示例与自定义插件
├── docs/                 # 插件与模板开发文档
├── tests/                # 单元测试
├── main.py               # 命令行入口
├── scanner.cfg.example   # 配置文件示例
├── CHANGELOG.md          # 更新日志
└── README.md
```

---

## 开发与测试

```bash
# 单元测试
python -m pytest tests -q

# 语法检查
python -m compileall -q core modules utils gui webui main.py __main__.py

# PoC 模板校验
python tools/poc_lint.py --quiet

# 模块与规则自检
python main.py --stats
```

CI 在 Ubuntu 与 Windows 上覆盖 Python 3.10、3.12、3.13 和 3.14，执行语法检查、单元测试与本地冒烟扫描。

提交代码前请确保：

1. 新模块已正确登记并可通过 `--stats` 自检；
2. 新模板可通过 `tools/poc_lint.py`；
3. 行为变更已补充测试；
4. 用户可见变更已更新 `CHANGELOG.md`。

---

## 更新日志

完整版本历史见 [CHANGELOG.md](CHANGELOG.md)。

近期版本：

- **v14.8.0** — 子域名自动递归扫描、PoC 模板增至 11904、新增 5 个 CVE 版本检测。
- **v14.7.0** — PoC 模板增至 11862（2026 CVE 856）、Proxmox CVE-2026-157312 检测、-t 无上限、防御侧 16 项升级。
- **v14.6.0** — 回归误报量化、指纹预筛选、headless 执行器、报告 diff、pip 入口、GraphQL/JWT 检测面，模块增至 90 个。
- **v14.5.0** — 资产发现、WAF 识别、API 测参、越权检测、代理池、断点续扫、增量扫描、多语言报告、交付打包、Burp 联动、持续监控、插件市场与自定义 YAML 规则，模块增至 88 个。
- **v14.4.0** — 连接池优化、PDF 报告、模板校验与增量更新、GUI 拆分、57 处模板修复、20 项审查修复。
- **v14.3.0** — GUI 布局重构、多目标并发、请求/响应双栏查看。
- **v14.2.0** — 中高危聚焦、报文取证、GUI 目标与原始请求导入。
- **v14.1.0** — 全模块并行优化与规模上限可配置。
- **v14.0.0** — 图形界面、结果库、SARIF、OOB 回连、双账号越权与服务扩展。

---

## 许可证

本项目采用 [MIT License](LICENSE)。

PoC 模板库包含来自 [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) 的模板，其许可证见 `pocs/nuclei/LICENSE.md`。

---

## 免责声明

本工具仅供**授权渗透测试、安全研究与教育学习**使用。

使用者必须在测试前取得目标系统所有者的明确书面授权，并严格遵守授权范围、测试时间、速率限制和数据处理要求。任何未经授权的扫描、入侵、数据访问或服务干扰均可能违反法律法规。

使用者应自行承担使用本工具产生的全部后果。开发者不对任何滥用行为或由此造成的损失负责。
