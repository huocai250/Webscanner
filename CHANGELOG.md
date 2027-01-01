# 更新日志

## 未发布

### 🧪 每日 CVE 检测更新（2027-01-02）
- nuclei-templates 上游 main（eefb2d55）自昨日同步点 8a6c3a6b 后 15 个提交均为 chore/CI（EPSS/KEV 标签/新签名 digest-v2/checksum/stats 及 CI 安全加固），无新增模板；同步其中 1 个实质元数据更新：CVE-2020-9425（rConfig 信息暴露）加 vkev 标签，跳过 4388 个仅 EPSS/签名 churn 的文件
- 新增内置版本检测模板 1 个：WordPress Contest Gallery 插件 CVE-2026-160013（代码注入 RCE，CVSS 9.9、低权限认证，2027-01-01 公开；<35.0.3，修复 35.0.3，经插件 readme.txt 的 Stable tag 读取版本）；为指纹/版本检测，不发送利用载荷
- 近 24-48h 核查：CISA KEV 最新目录仍为 2026-12-31 版（HaloPSA 已昨日处理），1 月 1-2 日无 KEV 新增；同批公开的 Dolibarr CVE-2026-163740（LDAP 空密码认证绕过，8.0.0-24.0.4）、NocoBase CVE-2026-163905（<2.2.59 越权）、Pexip Infinity CVE-2026-156884 因无可靠未授权版本指纹未收，避免误报
- 模板总数 11908 → 11909（nuclei 11869、builtin 40）

### 🧪 每日 CVE 检测更新（2027-01-01）
- nuclei-templates 上游 main（8a6c3a6b）自昨日同步点 83c103e4 后仅 6 个 chore 提交（EPSS/KEV 标签/签名/checksum），无新增模板；同步其中 3 个实质元数据更新：CVE-2022-4375（Mingsoft MCMS SQL 注入）、CVE-2026-63189（Dialoqbase 路径穿越）、CVE-2026-68524（Apache OFBiz RCE）加 vkev 标签，跳过 4171 个仅 EPSS/签名 churn 的文件
- 新增内置版本检测模板 1 个：HaloPSA CVE-2026-160777 / CVE-2026-160778（Halo2Shell 未授权认证绕过/RCE，2026-12-31 列入 CISA KEV；自托管 stable <2.250.115、beta 2.251.0-<2.264.9，修复 2.250.115 / 2.264.9，经未授权 /api/InstanceInfo 读取 app_version）；为指纹/版本检测，不发送利用载荷
- 近 48h 其余 KEV 新增（PaperCut、Trellix HX、vCenter 等 2026-12-30 批次）已在昨日更新中处理或说明未收理由，本轮无其他可可靠版本检测的新增
- 模板总数 11907 → 11908（nuclei 11869、builtin 39）

### 🧪 每日 CVE 检测更新（2026-12-31）
- nuclei-templates 上游 main（83c103e4）自昨日同步点 38ca652 后仅 6 个 chore 提交（EPSS/KEV 标签/签名/checksum），无新增模板；同步其中 1 个实质元数据更新：CVE-2026-156569（Webmin 认证绕过）加 vkev 标签，跳过 3736 个仅 EPSS/签名 churn 的文件
- 新增内置版本检测模板 3 个：VMware vCenter CVE-2026-149566（sendmail 命令注入，2026-12-30 列入 CISA KEV；8.0 <8.0 U3n build 26005925 / 9.0.x <9.0.2.0400 build 26013648 / 9.1.x <9.1.2.0100 build 26005978，经 SOAP RetrieveServiceContent 版本查询读取 fullName 版本+build）、JetBrains TeamCity CVE-2026-111094（未授权 RCE，VulnCheck 已观察到利用尝试；<2026.2，2026.1 线 <2026.1.4、2025.11 线 <2025.11.8，登录页页脚版本）、Langfuse CVE-2026-160460（Worker RCE，CVSS 9.4；3.140.0-3.227.2 / 4.0.0-4.105.0，修复 3.227.3 / 4.106.0，/api/public/health 版本）；均为指纹/版本检测，不发送利用载荷
- PaperCut CVE-2026-94182/160616/160618 与已收录的 CVE-2026-160619 同批同修复版，已被现有模板覆盖，不重复建；Trellix HX 三个 KEV 漏洞（CVE-2026-13403/107101/107105）修复靠 Security Content 包、控制台版本号不变，版本检测会误报已修复机器，未收；code-server CVE-2026-111497 登录页不暴露版本，未收
- 模板总数 11904 → 11907（nuclei 11869、builtin 38）

## v14.8.0

**子域名自动递归扫描与模板持续更新**：存活子域一键自动全流程扫描，PoC 模板增至 11904 个。

### 🔁 子域名自动递归扫描
- 新增 `--recursive-subdomains`：主目标扫完后，存活子域名（字典 + crt.sh 发现、DNS 存活且 HTTP(S) 有响应）逐个自动作为新目标跑完整流程（全部模块 + PoC + 现有利用模块），报告按子域主机名后缀分别落盘
- `--recursive-depth` 控制层数（默认 1，最大 5），`--recursive-max` 控制子目标总数上限（默认 50）；BFS 去重防循环，单子域失败不拖垮整批
- passive 模式不递归；子目标继承 `--no-exploit`/`--redact`/代理/限速，作用域锁定子目标自身，显式 `--scope` 时 scope 外子域跳过；批量 `-f` 模式同样支持

### 🧪 每日 CVE 检测更新（2026-12-30）
- 同步 nuclei-templates 上游 main（38ca652，v10.5.5 之后）新增模板 9 个：CVE-2026-102738（NPMplus 路径穿越）、CVE-2026-108107（PHPNuxBill SQL 注入）、CVE-2026-11964（WordPress User Registration 认证绕过）、CVE-2026-150156（OpenCloud 代理认证绕过）、CVE-2026-156125（Snipe-IT 认证绕过）、Milvus 未授权配置泄露、LubeLogger/Quickwit/Warpgate 面板指纹；另同步 3 个实质更新（IBM API Connect 大小写匹配修复、CVE-2024-5806、CVE-2026-110355），跳过 3667 个仅 EPSS/签名元数据的 churn 更新
- 新增内置版本检测模板 3 个：PaperCut NG/MF CVE-2026-160619 等 7 个漏洞（26.x ≤26.0.7 / 25.x ≤25.0.14 / 24.x 及更早，修复 26.0.8 / 25.0.15）、SonicWall SMA1000 CVE-2026-152654（12.4.x ≤12.4.3-03670，KEV，修复 12.4.3-04052）、Movable Type CVE-2026-139968（修复 9.3.3 / 9.0.13 / 8.8.9，KEV）；均为指纹/版本检测，不发送利用载荷
- 模板总数 11892 → 11904（nuclei 11869、builtin 35）

### 🧪 每日 CVE 检测更新（2026-12-29）
- 新增内置版本检测模板 2 个：Apache ActiveMQ Classic CVE-2026-149118（5.14.0-5.19.12 / 6.0.0-6.4.0，WebSocket 未授权 RCE）、HestiaCP CVE-2026-160185（1.10.0-1.10.5，FTP 路径命令注入提权）；均为指纹/版本检测，不发送利用载荷
- nuclei-templates 上游仍为 v10.5.5（其后仅 EPSS/签名/checksum/WordPress 插件版本等 chore 提交），无新模板同步
- 重建 PoC 索引：补入 28 个已在仓库中但未被旧索引收录的 nuclei 模板、清理 3 个过期索引分片，模板总数 11862 → 11892

## v14.7.0

**模板大同步与防御侧升级**：PoC 模板增至 11862 个，误报治理与稳定性全面加固。

### 🧪 检测扩面
- 同步 nuclei-templates 最新版：模板 8595 → 11862（+3267），2026 年 CVE 模板 237 → 856
- 新增指纹（technologies）1221、osint 1077、cves 803、misconfiguration 60、exposed-panels 56 等分类模板
- 新增 Proxmox VE CVE-2026-157312 内置检测模板：识别 VE 7/8 面板（无修复包分支）即命中提示，VE 9 需主机核对 spiceterm/vncterm 版本

### 🎯 准确性与误报治理
- 误报库默认套用（存在时），`--no-fp` 可关闭；误报套用前移到攻击链组装之前
- 置信度按证据分级：回连/双轮确认/报错签名为确认，版本/指纹/签名推断为疑似
- PoC DSL duration/response_time 填真实耗时，未知字段加载期计数告警
- 指纹预筛选报告跳过模板数与原因分布，标注覆盖损失
- 误报规则 90 天过期、命中审计，category 作用域需二次确认
- 回归场景扩至 10 个（新增软 404/WAF/文档/SPA/时延抖动陷阱），按模块输出 FP/FN，`--ci-gate` 门槛

### ⚡ 稳定性与性能
- `-t/--threads` 取消 256 上限，连接池随线程数放大，Web UI/GUI 同步无上限
- 响应流式读取默认 5MB 上限并标注截断，总 deadline 默认 timeout×3
- 请求预算尝试即计数（含失败重试），失败分类统计
- POST/PATCH 默认不重试，429 Retry-After 全局退避，连续 403/429 熔断暂停
- 模块软超时 `--module-timeout`，超时记 incomplete 不拖住整扫
- 缓存失败不永久缓存（30s TTL），软 404 相似度改 ratio 同口径，缓存 LRU 上限
- 爬虫 URL 规范化去重、sitemap/robots 种子、JS 路由提取，检查点增量落盘

## v14.6.0

**优化升级**：回归量化、提速、检测扩面与交付体验，模块增至 90 个。

### 🎯 质量与提速
- 真实场景回归与误报量化：5 场景自动回归，检出率/误报率/精确率量化表，`--min-recall/--max-fp` 门禁
- 模板按指纹预筛选：`--poc-prefilter [strict|prioritize]`，只跑匹配指纹的 PoC 模板
- headless 模板执行器：`--headless`，Playwright 可选依赖，未装优雅跳过并提示

### 🧪 检测扩面
- GraphQL/JWT 检测模块：GraphQL 内省/批量/字段建议，JWT alg=none/弱密钥离线校验/kid 注入特征/exp 异常（只检测）
- 扫描对比报告：`--diff-reports OLD NEW`，新增/已修复/持续三分类

### 📦 交付与体验
- pip 命令入口：`webscanner` console_scripts
- 发布自动化：打 `v*.*.*` tag 自动测试、打包 zip 并发布 Release
- Web UI 升级：任务队列可视化、结果筛选 API、报告内嵌预览
- 插件市场做实：AST 审查加固、版本比较、统一 API 与 CLI search
- 英文 README（README.en.md）；main.py 参数解析拆分至 core/cli_args.py

## v14.5.0

**功能大更新**：资产发现、检测扩面、效率与交付全面升级，模块增至 88 个。

### 🔍 资产发现与识别
- 资产发现：子域名字典 + 证书透明日志（crt.sh）+ 端口并发探测
- 指纹规则扩充至 168 条，覆盖国内外 CMS、框架、WAF 与 CDN
- 新增 WAF 识别模块（25 家厂商签名）
- JS 敏感信息挖掘扩充：云厂商密钥、AppSecret 等规则与熵值通用挖掘
- 目录枚举优化：分级字典与智能过滤，减少无效请求

### 🧪 检测扩面
- API 测参：Swagger/OpenAPI 导入，逐接口自动测参
- 越权检测：双账号 Cookie 重放对比
- 新增参数污染、HTTP 请求走私时序探测、OAuth 配置检查、批量赋值、
  速率限制、备份文件、调试端点、自定义 YAML 规则等检测模块
- 字典管理：弱口令与目录字典导入、更新与维护

### ⚡ 效率与稳定性
- 代理池：多代理轮换与健康检查
- 断点续扫：任务状态持久化，中断后接着扫
- 增量扫描：页面哈希比对，只测发生变化的部分
- 请求重放：从报告或发现一键重发验证
- 误报标记：标记后后续扫描自动降噪

### 📦 交付与联动
- 多语言报告（中英文模板切换）
- 交付打包：报告、证据与原始数据一键打包
- Burp 联动：导入 Burp 流量、导出发现
- 持续监控：定时重扫与新增告警；Webhook 通知（钉钉/飞书/通用）
- 插件市场：社区模块安装与更新；Web UI 任务队列排队看进度

## v14.4.0

**P1 升级 + 模板修复 + 全面审查 20 项修复**：本地漏洞靶场验证 26/26，
单测 129/129，全模块正常模式实测通过。

### 🚀 P1 升级
- 性能：ScanContext 全局共享 HTTPAdapter 连接池（cookie 隔离）
- 插件/PoC：新增插件开发文档、poc_lint 模板校验、update_pocs 增量同步
  （含本地补丁保留机制 local-patches.json，三方合并/冲突保护）
- 报告：零依赖 PDF 导出（中文子集嵌入）、报告模板定制
- GUI 拆分：gui/app.py 拆为 theme/widgets/views/controller

### 🧩 模板修复（57 处）
- severity=unknown 40 个逐个定级；binary matcher 引擎实现（7 个）；
  xpath 转 regex（2 个）；坏 regex 修复（3 个，Go RE2→Python）；
  非 HTTP 模板 5 个移至 pocs/unsupported/。8595 模板 lint 0 错误

### 🐞 审查修复 20 项
- 止血：GUI 漏导入、扫错目标、update_pocs 删除保护、
  SARIF 默认不脱敏（--redact 才脱敏）、UI 泵异常恢复
- 边界：passive 真被动、--no-exploit 真尊重
- 可靠性：裸域名归一化、作用域重定向逐跳校验+比端口、配置出错停扫、
  批量异常隔离、未授权匿名对照、payload 编码分层、matcher 判值
- 系统性：基线签名（SSTI 随机大数双轮）、参数校验、指纹 CVE 区间修正、
  --redact 脱敏补全、证据只附同请求、OOB 唯一 token

## v14.3.0 (gui)

**图形界面重构**：布局重排 + 多目标并发 + 报文双栏同屏 + 自绘控件，
命令行与 Web UI 行为不变，全部向后兼容。

### 🖥️ 布局重排
- 主窗口改为四段式：深色标题条 → 摘要条（4px 风险色条）→ 主体 → 固定底栏
- 左栏改为「卡片 + 可滚动区 + 固定操作区」：目标 / 鉴权信息 / 扫描强度 /
  检测选项 / PoC 五张卡片，开始/停止与进度条不随滚动消失
- 选项区支持滚轮（Windows `delta`、X11 `Button-4/5`），用 `winfo_containing`
  判断指针位置，不抢右侧结果表/日志的滚动
- 右侧「结果在上、日志在下」分栏，最小窗口 1180×780

### 🔀 多目标并发
- 新增「多目标并发扫描」开关 + 2-16 路数框（未勾选时置灰）
- 实现：`ThreadPoolExecutor(thread_name_prefix="wvs-target")` 并发跑多个
  目标，结果加锁合并（`ScanResult.merge`），停止信号逐目标生效
- 单目标仍按「并发线程」内部并发，两种并发互不干扰；日志标注「并发 K 路」

### 📨 报文一屏可见
- 漏洞详情窗重写：顶部等级徽标 + 分类/置信度/URL/描述/证据，
  中部左右分栏「HTTP 请求 | HTTP 响应」（可拖动分隔条），
  底部「复制请求 / 复制响应 / 复制全部 / 关闭」
- 请求/响应各带纵横滚动条，首行加粗、头部字段着色；900×520 下两栏仍等宽
- 报文内容仍来自 `core/evidence.py`，Cookie/Token 已脱敏

### 🎨 视觉与控件
- 新增配色与样式表：卡片白底 1px 描边、主色 `#2f6fdb`、
  按钮 Primary/Danger/Ghost 三态、表格行高 26px 斑马纹、进度条 10px
- 勾选框改为自绘 `Toggle`（Canvas 圆角方块 + 白勾）：Tk 9 的 clam 主题会把
  指示器画成「叉」，自绘后 Windows/Linux/macOS 表现一致，支持悬停/焦点/空格键

### 🐞 修复
- **多目标并发时日志死锁**：子线程原先直接 `root.after` 触碰 Tk，两线程同时
  打印会互等；改为线程安全队列 + 主线程 40ms 泵（`_pump_ui`），
  `_TextStream` 加锁防串行
- **导出栏跑到页面中间**：`_build_footer` 仍用 `grid(row=2)`，与主体同格被覆盖；
  改为 row=3 分隔线 + row=4 页脚
- **勾选框显示为叉**：见上，自绘 `Toggle` 替代 `ttk.Checkbutton`
- **线程数兜底**：`core/scanner.py` 增加 `MAX_THREADS = 256`，
  配置/CLI/分布式传入 `0`、负数或超大值时统一收敛，避免 `ThreadPoolExecutor` 抛错

### ✅ 验证
- `pytest -q` 94 passed；`pyflakes` / `compileall` 全绿
- 布局审计：1180×780 与 1500×900 下 `overflow=0`，页脚贴底
- 并发实测：两目标并发扫描结果合并正确（findings 12 / requests 418）
- mainloop 实测：189 行日志正常滚动、4 条结果入树、摘要同步更新

## v14.2.0 (feature)

**聚焦中高危 + 报文取证 + GUI 导入**：三项按现场反馈落地，全部向后兼容。

### 🎯 只测中高危
- 新增 `--min-severity {low,medium,high,critical}`（默认 `medium`）：
  - 报告侧：低于门槛的发现直接丢弃并计数（终端/JSON 显示「已过滤 N 条」）
  - 扫描侧：`core/registry.py` 给每个模块标注 `SEVERITY_CEILING`，
    上限低于门槛的模块整块跳过（`medium` 下跳过 info / cveversion / headerpolicy / hpp）
- 同一套门槛贯通 GUI（下拉「报告门槛」）与配置文件（`min_severity=high`）

### 📨 请求/响应报文可见
- 新增 `core/evidence.py`：从 `resp.request` 还原完整请求行/头/body，
  响应侧优先用 `resp.raw.headers` 取原始头；环形缓冲（默认 400 条）按 URL 反查
- 每条发现自动挂 `http_request` / `http_response`（`--no-http-capture` 关闭）
- 渲染：终端一行摘要、Markdown `<details>`、HTML 双栏折叠、SARIF `properties.httpRequest/Response`
- 报文默认脱敏（Authorization / Cookie / Set-Cookie / password·token·secret / 长串 / 手机号 / 邮箱）

### 🖥 GUI 支持导入
- 目标：单个输入 + 「粘贴多个」/「导入文件」/「Burp 请求」三入口，多目标顺序扫描后合并
- 鉴权：额外请求头、Cookie 输入框（`k: v; k2: v2` 语法）
- 详情：双击结果弹出「详情 / 请求报文 / 响应报文」三页，支持复制当前页或全部

### 🐞 修复
- SARIF 的 `properties` 被重复构造覆盖，导致 `httpRequest` 丢失（改为复用同一个 dict）
- `ScanResult.merge()` 无返回值（GUI 多目标合并拿到 None）
- JSON `summary` 补 `min_severity` / `suppressed`

### 🧪 验证
- `pytest` 94 passed（新增 6 条：门槛过滤、严重级归一、报文脱敏、报文还原与反查、结果合并、模块天花板）
- 本地 fixture：`--min-severity high` 下 21 条被过滤、4 条 CRITICAL/HIGH 全部带报文；
  JSON/MD/HTML/SARIF 四种格式均含 `HTTP/1.1` 原文


## v14.1.1 (fix)

- 上传落点探测加缓存：同一目录只做一次目录列表探测，避免 8 种后缀 × 120 候选
  把请求预算打光；候选上限收敛到 40（目录命中仍排最前）。
- 复测：`pytest` 88 passed，`--parallel` 全量扫描结果与顺序模式一致。

## v14.1.0 (feature)

**去掉硬上限 + 真并行**：把 v14.0 留下的四条「已知限制」逐条拆掉，
并把散落在各模块里的硬编码上限统一改成可配置项。

### ⚡ 并行

- `--parallel` 不再只并行被动模块：Crawler（注入点来源）与 Fingerprint（PoC 模板
  匹配依据）先单独跑，其余 78 个模块进同一个池子；`--parallel-workers N` 控制并发。
- 实测同一 fixture 全量扫描：33.5s → 12.2s（2.7×），发现集合完全一致（28 条）。

### 🔗 PoC 引擎 req-condition 全量语义

- `body_1` / `header_2` / `raw_3` 这类带下标的匹配文本现在真正指向对应前序响应
  （之前只取最后一条，`req-condition: true` 模板等于只看末次结果）。
- 新增 `--max-combos N`：单模板 payload 组合上限可关掉（`0` = 不限制），
  不再被写死的 500 截断。

### 🎯 上传落点

- `_candidates()` 从「猜 7 个目录」扩到：正文 URL/路径、文件名出现位置、
  JSON 的 url/path/file 字段、`Location`/`Content-Location`/`X-File-Path` 响应头、
  21 个常见上传目录的目录列表探测、`--webroot` 追加目录，命中目录排最前。
- 候选上限 `--max-endpoints`（默认 120）。

### 🗄 写 Shell 成功率

- Redis / MySQL 支持多个 Web 根（`--webroot` 可重复，与 `--redis-webroot` /
  `--mysql-webroot` 合并去重），逐个尝试并在成功后回读验证。
- MySQL `INTO OUTFILE` 被 `secure_file_priv` 挡住时，回退 `general_log` 写文件验证，
  能写即报 CRITICAL 并记录落地路径。
- Shell 命名带随机串，避免 `already exists` 卡死；`.php` → `.phtml` → `.php5` 依次尝试。

### 🧹 其他

- 其他上限一并可配：`--max-endpoints` 同时作用于 Swagger 端点、越权对比 URL、
  PII 页面与 JS 文件数；Web UI 的线程/URL/速率上限放宽到 256 / 100000 / 1000。
- 启动 banner 的「N 检测模块 · N PoC」改为实时计算（之前写死 63 个模块）。
- 新增 5 个单测；`pytest` 88 passed。

## v14.0.1 (fix)

**误报治理与检测盲区修复**：对 v14.0.0 做了一轮「真跑一遍看结果」的审计，
修掉 6 处会造成假阳性或漏报的问题。

### 🎯 误报

- **SSRF 内网端口探测**：原先只要扫描器本机能连上 127.0.0.1:PORT 就报「SSRF 内网服务可达」，
  一个完全忽略参数的静态站点能被刷出 6 条 HIGH。改为「先用必然关闭的端口取基线，
  再要求目标响应里出现基线中不存在的协议 banner」，证据必须来自目标侧。
- **SQLi UNION**：参数被原样回显（如 `/fetch?url=`）时，payload 里的标记串会被误判成
  UNION 回显列；现在 payload 整体回显时直接放弃该参数。
- **SMB / SSH**：未认证只探测到服务 banner 时归入新分类「服务暴露」，
  不再挂在「SMB 弱口令 / SSH 弱口令」名下误导读者。

### 🐞 漏报与稳定性

- **报错型 SQLi 漏报**：`ERROR_PATTERNS` 缺 `You have an error in your SQL syntax`、
  `Unknown column '...' in`、`Table '...' doesn't exist` 等最常见的 MySQL 报错；
  部分服务端 4xx/5xx 后立即断链，连接池复用会读到空 body，导致整类检测静默失效。
  现在补齐 6 条模式，并在空 body 时用独立连接（`Connection: close`）重取一次。
- **Cookie 分析不完整**：`Set-Cookie` 合并成一行时只分析了第一条，
  改为统一走 `utils.http.iter_set_cookies` 逐条解析（含 `__Host-`/`SameSite` 判定）。
- **JSON 报告字段不一致**：`summary` 里补 `score` / `grade`，与 `meta` 对齐，CI 里不用再翻 meta。

### 🧹 代码质量

- `pyflakes` 全量清零：删除 12 处未使用 import、5 处无占位符 f-string、
  1 处死代码分支；`render.available()` 改用 `importlib.util.find_spec` 探测 playwright。
- 新增回归测试：SQLi 报错模式覆盖（3 个真实报错样本）、分类别名归并、服务暴露分类。
- `pytest`：83 passed。

## v14.0.0 (feature)

**图形界面 + 工程化底座**：从「一个能打的脚本」变成「装得下、跑得久、看得懂」的工具——
同一份代码既有 Tkinter 桌面端也有纯命令行；模块自动注册、结果能入库续跑、报告能进 CI。

### 🖥 图形界面（跨平台，CLI 保留）

- 新增 `gui/app.py`（Tkinter，标准库，零新增依赖）：目标/线程/速率/深度/超时、利用开关、
  PoC 选项、输出目录、Authorization 勾选；`开始扫描/停止/打开报告目录`；
  日志区实时滚动；扫描结束展示评分/等级/请求数，并可一键打开 HTML 报告。
- 入口：`python main.py --gui`；`gui.main(cfg_defaults)` 也接受 dict/ScanConfig，
  便于从 CLI 或脚本带入参数。`--web`（Flask）与纯 CLI 模式均保留。

### 🧱 工程化底座

- **模块自注册**：新增 `core/registry.py`（ORDER/DISPLAY/PAYLOAD_TABLE + `modules.__all__` 发现），
  `core/engine.py` 从 291 行硬编码瘦身到静态委托；`--stats` 输出模块数/规则数/登记遗漏。
- **分类常量化**：新增 `core/categories.py`，79 个分类 + 别名归并（`"SQL注入"`→`"SQL 注入"`）
  + OWASP Top 10 映射；`Finding` 写入时统一归并，修掉 v13 攻击链规则静默失效的问题。
- **统一响应指纹**：`core/scanner.py` 新增 `Snapshot` / `normalize_body` / `body_similarity` /
  `snapshot()`，软 404 判定改为「归一丝相似度 + 长度差 + 标题命中」，跨模块共享。
- **结果聚合**：`ScanResult.aggregated()` 按 (分类/等级/结论) 合并，报告单列聚合视图。
- **脚手架**：`--new-module NAME` 生成 `modules/<name>.py` 骨架并提示注册位置。
- **配置补齐**：`configfile` 映射从 17 键扩到 30 键（含 poc_*、scope、输出、布尔解析与下限校验）。

### 📦 平台能力

- **结果库**：`core/db.py`（SQLite，默认 `~/.webscanner/results.db`）——
  `--db` 入库、`--resume SCAN_ID` 载入历史去重、`--diff SCAN_ID` 输出新增/已修复。
- **SARIF 2.1.0**：`--sarif out.sarif`，带 ruleId/level/properties（severity/confidence/owasp），
  可直接接 GitHub Code Scanning；`--redact/--no-redact` 控制证据脱敏（密码/令牌/PII）。
- **OOB 回连**：`core/oob.py` 自带 HTTP 信标（`--oob-listen`）或 interactsh（`--oob-server`）；
  Log4Shell 命中回连即 CRITICAL「确认」，否则保持「已发送」口径。
- **无头渲染**：`core/render.py`（Playwright 可选），`--render` 让 SPA 链接在渲染后再爬。
- **分布式**：`core/distributed.py`（Redis 可选），`--enqueue FILE --broker URL` 投递、
  `--worker` 消费执行并回传结果。
- **登录会话**：`core/login.py`，`--login-url/--login-data/--login-user/--login-pass`，
  支持从响应提取 token 并写入 `Authorization`。
- **双账号越权**：`--auth-a/--auth-b`；新增 `modules/authz.py`（水平越权 0.95 相似度、
  权限倒置 401/403→200）与 `modules/apispec.py`（Swagger/OpenAPI 解析后逐端点匿名重放）。

### 🔐 新增服务级模块（5 个）

- **Docker Engine**（modules/docker_exploit.py）：/version 匿名可读 → CRITICAL；
  Privileged/Binds 逃逸面 → HIGH；`/containers/create` 可受理 → HIGH（201 时立即清理）。
- **Kubernetes**（modules/k8s_exploit.py）：6443 apiserver（secrets 可列 → CRITICAL）、
  10250 kubelet `/pods` 匿名可读 → CRITICAL、10255 只读端口 → HIGH。
- **SSH**（modules/ssh_exploit.py）：banner 与弱算法识别；paramiko 可用且开利用时做 10×12 口令
  验证，命中落 `store.add_cred`。
- **SMB**（modules/smb_exploit.py）：手写 SMB2 NEGOTIATE/NetBIOS 会话请求解析方言；
  SecurityMode 允许 NTLM 中继 → MEDIUM；impacket 可用时做口令验证。
- **凭据复用**（modules/reuse.py）：把前面拿到的凭据在 22/3306/6379/5432/8080/9200 上重放，
  先做无凭据基线避免把「本来就不鉴权」误判成复用命中。

### 🩹 修复

- `modules/upload.py` 增补两段式链（.htaccess 改解析规则 + .wvs shell）、.phar、.user.ini。
- `core/poc_engine.py` 支持 `raw` 多请求与 `req-condition`（按序发完再判定，可引用 `status_code_1`）。
- `main.py` 清理 v13 遗留的重复分支；`--fast` 跳过集合补齐 v13/v14 重型模块。
- `poc_engine._do_request` 统一走 `request_method`，非 POST 方法不再被降级成 GET。

### ✅ 质量

- 单元测试 66 → 82：新增 registry/categories/snapshot/db/SARIF/redact/scaffold/OOB
  以及 Docker/K8s/SSH/SMB/复用/API 规范/越权/登录的覆盖。
- `py -m pytest tests -q` → **82 passed**；`python -m compileall -q core modules utils gui webui main.py` 通过。
- CI 矩阵：Ubuntu / macOS / Windows × Python 3.10 / 3.12 / 3.13 / 3.14。

## v13.0.0 (feature)

**服务级利用 + 攻击链编排**：从「打 Web 漏洞」扩到「打整条基础设施」——Web 层找到的凭据/端口/文件
直接喂给服务级利用模块，最后串成攻击链、汇总成战利品。

### ⚡ 新增 9 个服务级利用模块

- **Redis 未授权**（modules/redis_exploit.py）：纯 Python RESP 客户端；INFO 取证 → CONFIG SET
  dir/dbfilename + SET + SAVE 写证明文件 → --redis-webroot 写 WebShell / --redis-ssh-key 写
  authorized_keys / --redis-cron 写 crontab；写完自动还原 dir/dbfilename 并 DEL 落地 key。
- **MySQL 弱口令**（modules/mysql_exploit.py）：手写 MySQL 协议（mysql_native_password +
  caching_sha2_password，含 fast-auth 0x03 / full-auth 0x04）；5×14 字典并行爆破；登录后取
  版本/当前用户/secure_file_priv、LOAD_FILE 读文件、INTO OUTFILE 写 WebShell、枚举库表。
- **Tomcat Manager**（modules/tomcat_exploit.py）：9 组默认口令；成功后内存生成 WAR（含 JSP shell）
  → PUT /manager/text/deploy → 回读执行 id；另含 CVE-2017-12617（PUT 写 JSP）。
- **ActiveMQ 文件写**（modules/activemq_exploit.py）：PUT /fileserver/x.jsp → MOVE 挪进 admin/ → 执行。
- **Jolokia**（modules/jolokia_exploit.py）：/jolokia/list MBean 枚举、logback reloadByURL、
  jvmtiAgentLoad（--jolokia-agent）。
- **Nacos**（modules/nacos_exploit.py）：CVE-2021-29441（User-Agent: Nacos-Server 绕过鉴权建用户）
  → 登录拿 token → 批量导出配置中心 dataId。
- **Solr 模板注入**（modules/solr_exploit.py）：CVE-2019-17558，开 params.resource.loader.enabled
  → s=${7*7} 判定 → ProcessBuilder 执行命令。
- **Elasticsearch 未授权**（modules/es_exploit.py）：/_cat/indices 列索引 → 抽样 _search（脱敏）
  → PUT /_wvs_*/_doc/1 验证可写后删除。
- **日志投毒 RCE**（modules/logpoison.py）：UA/Referer/XFF 写 PHP 代码 → LFI 包含日志
  （apache/nginx/proc/self/environ/xampp/iis）→ 区分「可读未执行」与「已执行」。

### 🔗 攻击链与战利品

- **core/chains.py**：11 条链路规则（SQLi→取数、LFI→投毒→RCE、上传→WebShell、Redis→文件写、
  MySQL→文件读写、Tomcat→WAR→RCE、JWT→伪造、XXE→读文件、SSRF→元数据、Jolokia/Solr/Nacos→
  中间件接管、ES→数据面）；build_chains() 按命中类别组装，run_pivots() 在端口扫描发现
  6379/6380 时自动补跑 Redis 利用。
- **core/store.py**：会话级战利品仓库（凭据/令牌/读取的文件/Shell/端点），全模块写入、
  --session-out 导出 JSON，终端/HTML/Markdown 报告单列「战利品」小节。
- 报告新增「攻击链」小节（终端 + HTML + JSON + Markdown）。

### 🛠 其它新增

- **-r/--input-request**（core/rawrequest.py）：直接吃 Burp「Copy as raw」，还原目标/头/Cookie/body，
  可用 --scheme 覆盖协议。
- **--parallel**：被动模块并行执行（首个模块仍串行，保证注入点/指纹先就绪）。
- **--no-chains**：关闭攻击链与 pivot。
- **服务级目标指定**：--redis / --mysql 支持 HOST:PORT，可多次；--mysql-users / --mysql-passwords
  覆盖字典；--redis-webroot / --mysql-webroot / --jolokia-agent 指定落地路径。
- 每个模块结束时打印耗时（`✔ 完成 [模块] 用时 x.xs`），便于定位慢模块。

### ⚡ 性能

- MySQL/Redis 先做端口预检，端口不通直接跳过（Windows 上被拒连接可能耗 2s/次，
  原先 70 次组合要 143s）；MySQL 字典改为并行 + 命中即停。
- 全量扫描（本地 fixture）：159s → 14.3s。

### 🧪 测试

- 单元测试 57 → 66：RESP 编码、MySQL lenenc 解析、WAR 生成、原始请求解析（含 CRLF 双写归一）、
  战利品去重、链组装与去重、新模块导出、端口/字典常量。
- 实测：服务级模块对未开放端口正确跳过；攻击链输出「上传 → WebShell → 命令执行」「SSRF → 云元数据 / 内网」；
  战利品导出 `凭据 0 | 令牌 6 | 读取文件 6 | Shell 1`。


## v12.2.0 (feature)

**恢复利用级能力**：取消 v1~v12.1 的「只检测不利用」限制，扫描器默认把攻击链走完并取回证据。
新增 --no-exploit 一键退回纯检测口径（配置键 exploit，默认 True）。

### 🆕 新增利用能力

- **XXE**（modules/xxe.py 重写）：外部实体读 /etc/passwd、/etc/hosts、win.ini、
  system32\\drivers\\etc\\hosts；php://filter/convert.base64-encode 取源码；
  --canary 可用时发 OOB DTD 回连。
- **SSRF**（modules/ssrf.py 重写）：AWS 实例元数据/IAM 凭据、GCP、Azure、阿里云
  100.100.100.200、腾讯云、ile:// 读文件；内网 10 端口探测 + banner 识别；
  gopher:// 打内网 Redis（INFO 回显判定 CRITICAL）。
- **SQLi**（modules/sqli.py）：UNION 列数探测 → 标记定位回显列 → 取
  ersion()/database()/user() → information_schema 枚举库表（--dump-limit）。
- **JWT**（modules/jwt_check.py 重写）：40 条内置弱密钥 + --jwt-wordlist 爆破；
  破解后重签提权/延期 token，在「未认证返回 401/403」的端点上重放验证；
  lg=none 无签名伪造验证。
- **命令执行**（modules/lfi.py）：标记包裹执行 --exploit-cmd（默认 id）并抓真实回显；
  无回显时 sleep/ping -n 时延盲注。
- **文件上传**（modules/upload.py 新增）：8 种扩展名变体（.php/.php.jpg/.phtml/.pHp/
  .php5/.php./.jsp/.htaccess）上传后回读验证，命中标记 → CRITICAL。
- **载荷生成**（modules/payloads.py 新增）：--gen-payload java|php|python|dotnet|gopher-redis|gopher-cron。
- **Log4Shell**（modules/log4shell.py）：占位 canary 不再跳过，ndi 等变形载荷照样注入，
  占位域下报 INFO、可回连时 MEDIUM。

### 🆕 新增 CLI

--no-exploit --exploit-cmd --jwt-wordlist --dump-limit --upload-probe-only
--gen-payload --gen-cmd --gen-chain --gen-host --gen-port

### 🔧 修复（实测暴露的问题）

- jwt_check.verify_hs 原先重编码 header/payload 再比对，任何 token 都验不过 → 改用原始
  segment 字节 + hmac.compare_digest。
- JWT 重放误判：/login 的 Set-Cookie 会留在 session jar 里，受保护端点直接 200，
  导致「伪造 token 被接受」永远为假（或相反）。改用无 Cookie 的独立 session 判定。
- lfi._exec_cmd 把「payload 回显」当成命令输出（假阳性）→ 过滤 out == cmd 与含 cho 的输出。
- 上传同一 shell 被 8 个变体重复上报 → 去掉 tag、走主键去重、4xx 直接跳过。
- 模板/上传模块的重复 LOW（发现文件上传表单 每页一条）→ 按字段名 tag 去重。
- --no-exploit 下命令注入降级为 HIGH/疑似，不再冒充「已 RCE」。

### 📦 其他

- modules/__init__.py / core/engine.py：模块数 63 → 64（新增 UploadScanner）。
- core/version.py、pyproject.toml：版本 12.2.0。
- 测试：新增 7 个（JWT sign/verify/crack/forge_none、载荷生成、XXE 构建器、SSRF 元数据表、
  SQLi UNION payload、上传表单解析、exploit 默认值），总计 57 passed。
- 本地靶机实测（8903 fixture）：JWT 破解 + 伪造被接受、UNION 取库表、XXE 读 /etc/passwd、
  SSRF 五类元数据 + 内网端口 + gopher Redis、命令执行回显、上传 WebShell 全部命中；
  --no-exploit 复跑全部利用动作消失。

## v12.1.0 (fix)

全面修复准确性与跨平台问题，无新增检测能力、无破坏性变更（配置键、CLI
参数、报告格式保持兼容；`risk_score` 数值标定有变化，见下）。

### 🐛 误报治理（本地靶机回归：34 → 27 findings，高危以上全部为真实问题）
- 敏感路径暴露只认 200 → 现在 401/403 也算暴露面（降一级、标「疑似」）。
- 暴露判定补齐内容签名：`.pgpass` 的 `":"` 签名被响应头 `Content-Type:` 命中，
  任何页面都报暴露 → 签名只匹配正文，并改为正则签名。
- `modules/sensitive.py` 的 13 个暴露文件要求文件内容签名（`.git/HEAD` 必须有
  `ref:`、`backup.sql` 必须有 `INSERT INTO` 等），不再「200 即 CRITICAL」；
  首页密钥类证据全部脱敏。
- 捕获式站点（任意路径都返回同一页面）防护：模板引擎与 PoC 引擎在响应与软 404
  样本一致时，忽略「仅状态码/长度/头存在」的弱匹配（原来 8600 个模板全命中）。
- `spring-actuator-heapdump` 模板第二 matcher 只是「Content-Type 存在」→ 改为
  要求下载头里出现 `heapdump` 文件名。
- 模板 word 匹配会剔除「请求自身 URL/路径」的回显，避免 `/swagger.json` 因路径
  回显而命中 swagger 模板。
- `/actuator/shutdown` 等无签名调试端点改为要求 JSON 错误体特征，避免兜底页误报。
- 点击劫持判定去重（headers/csp/misconfig 三处重复 → 只保留 headers）；
  Cookie 安全改为解析全部 `Set-Cookie`（原先只看合并后的最后一条）。
- CORS：修复 `acao == origin` 分支提前 return 导致 `null` 源分支永不执行；
  `cors` 与 `corsadvanced` 改为收集全部探测 origin 后取最高等级。
- CSRF 只在表单字段名里找 token（原来搜整页文本，出现 "token" 字样即认为有防护）。
- HPP 语义修正：拼接/取首/取尾分别给出 LOW/INFO 结论（原来算了不用）。
- `in_scope()` 严格锁定目标主机（默认 scope 不再放行 `*.example.com`）。

### 🎯 风险评分标定
- 权重 40/20/8/2/0 → 25/12/4/1/0；按类别封顶 30 分、配置类 INFO 只记 0.25 折、
  「疑似」乘 0.5、`tag` 级去重。同一份本地靶机结果由 100（严重）降到 54（严重，
  但 HIGH 数量从 5 降到 3 且均为真实问题）。

### 🔌 PoC / 模板引擎
- 非 POST 请求不再全部降级为 GET（PUT/PATCH/DELETE/HEAD/OPTIONS 按模板声明的
  方法发送，body 只给 POST/PUT/PATCH）。
- 模板支持自动识别：`race`/`code`/`javascript`/`tcp` 等类型标记为不支持并跳过，
  日志显示「可执行/总数」。
- cookie 复用改用线程局部 Session（原先共享 `self.s.session`，并发下互相清空
  Cookie，存在串号风险）。

### 🪟 跨平台
- Windows 控制台：启动时强制 UTF-8 输出（GBK 下中文/图标会 `UnicodeEncodeError`
  直接崩溃），并尝试开启 ANSI 颜色；输出层统一走 `emit()`，管道断开不再抛栈。
- 端口/子域探测改用 `getaddrinfo`（IPv4/IPv6 双栈），不再只有 `gethostbyname`。
- 子域枚举增加泛解析（wildcard DNS）识别，避免整段误报。
- 新增 `.gitignore`（`__pycache__`、报告产物、IDE/OS 文件）。

### 🔐 Web UI
- `/report/<sid>` 校验 sid 格式（原来可路径穿越读任意文件）；可选
  `WVS_TOKEN` 鉴权（`X-Auth-Token` 头或 `?token=`）。
- `SCANS` 增加 TTL 与数量上限，扫描结束 1 小时后回收（原先进程内永久增长）；
  上传参数加 `_to_int/_to_float` 与上下限钳制。

### 🧹 其他
- 版本号统一到 `core/version.py`（CLI `--version`、报告 meta、HTML 标题、
  pyproject 一致），修掉报告里写死的 "v4.0"。
- `--config` 支持全部 30 个配置键（原先只有 17 个，`poc_*`/`scope` 写了没生效），
  非法值给出明确中文错误。
- 批量扫描配置改 `deepcopy`，避免多目标共享 `skip`/`headers` 引用。
- Log4Shell 在 canary 仍是占位域（`*.example`）时跳过并提示，不再无条件发 INFO。

### ✅ 回归
- 单元测试 44 → 50（新增：版本号一致性、canary 可用性、模板支持性、
  tag 级去重、配置类降权、多 Set-Cookie 解析、作用域严格锁定）。
- 本地靶机（Windows 11 / Python 3.14）fast 与全量扫描、GBK 控制台、批量模式、
  配置文件模式、四种报告格式均验证通过。

---

## v12.0.1 (fix)

### 🐛 修复
- 启动横幅仍显示 v11.0 → 修正为 v12.0（63 检测模块 · 8600+ PoC · 10000+ 规则）。
- `--list-pocs --poc-tags <tag>` 之前只过滤显示、未过滤返回结果，且 CLI 未把
  标签传给清单函数 → 现按标签正确筛选（如 thinkphp 仅列 12 条）。
- `--poc-only` 与 `--passive` 同时给出时 PoC 模块被被动过滤掉 → 显式
  `--poc-only` 优先，仍执行 PoC 扫描。
- 自定义 `--pocs` 目录与内置库模板 id 重复时会重复执行 → 加载时全局去重
  （自定义模板优先）。
- 缺失 `pocs/index.json` 时只加载内置应急集 → 回退为全量实时解析
  `pocs/nuclei`（较慢但可用，可用 build_poc_index.py 重建索引）。
- PoC `size` 匹配器在非 2xx 响应下可能误算内容长度 → 统一取实际响应体长度。
- `list_pocs()` 返回全库而非筛选结果 → 现返回过滤后的模板列表。

### ✅ 回归
- 单元测试 41 → 44（新增：库去重、--list-pocs 标签筛选、--poc-only 覆盖
  --passive），44/44 通过。
- 全库 8,600 模板对本地靶机回归：0 异常，16.5k 请求/26s。

---

## v12.0.0

### ✨ PoC 自动化验证（核心新增）
- **PoC 验证引擎** `core/poc_engine.py`：nuclei 兼容子集，支持 `http:` 模板、
  raw 原始请求（含列表）、多请求串联、variables/helper（{{BaseURL}}、
  {{randstr}}、{{base64()}}、{{hex_decode()}} 等）、DSL 匹配器（白名单求值）、
  extractors（regex/word/kval/json + internal 跨请求变量）、payloads 模糊测试
  （batteringram/pitchfork/clusterbomb，单模板 500 组合上限）、req-condition、
  stop-at-first-match、cookie 复用控制、redirects 控制。
- **PoC 扫描模块** `modules/poc.py`：内置应急集 + 指纹匹配的库模板默认执行；
  `--poc-only` 只跑 PoC；`--poc-all` 全库扫描；`--poc/--poc-tags/--poc-severity`
  筛选；`--pocs DIR` 追加自定义模板；`--list-pocs` 查看库清单。
- **内置 PoC 模板库 8,600+**：`pocs/nuclei/`（8,571 个，来自开源
  nuclei-templates，MIT 协议，已剔除 default-logins/token-spray/
  credential-stuffing 口令爆破类）+ `pocs/builtin/`（29 个中文应急模板：
  Log4Shell、Spring4Shell、Spring Cloud Gateway、Shiro、Struts2 S2-045/057、
  ThinkPHP、Confluence CVE-2021-26084/CVE-2022-26134、PHPUnit eval-stdin、
  ownCloud CVE-2023-49103、Fastjson、WebLogic SSRF、Actuator/Swagger/GraphQL/
  Druid/Nacos/phpMyAdmin/备份包等）。
- **预构建索引** `pocs/index.json`（13MB，8,600 模板秒级加载）+
  `tools/build_poc_index.py` 重建工具 + `pocs/STATS.json` 统计。
- **OOB 探测提示**：模板含 `{{interactsh-url}}` 且带内未命中时，自动记录
  "已发送 OOB 探测" 信息级发现，提示到 collaborator 确认回连。

### 🏗️ 其它新增
- **Web UI 升级 v12**：新增 "PoC 自动化验证 / PoC 全库扫描 / PoC 标签筛选" 选项。
- CLI 新增 `--pocs / --poc / --poc-tags / --poc-severity / --poc-all /
  --poc-only / --list-pocs`；`scanner.cfg.example` 增加 PoC 配置项。
- 启动展示的规则总量包含 PoC 库（10000+）。

### ⚙️ 工程与健壮性
- 全库 8,600 模板对本地靶机回归：**0 异常**、16.5k 请求/26s（32 线程）；
  作用域锁正确拦截模板中的第三方 API、云元数据（169.254.169.254）、
  内网/保留地址与 OAST 域名。
- 单元测试 41/41 通过（新增 DSL/helper/path 归一化/payload 上限/库规模/PoC-only
  计划等用例）。

### ⛔ 安全边界（一以贯之）
PoC 为**验证型**：默认载荷为无害标记/版本指纹/回显式探测，不包含破坏性利用、
数据窃取、持久化与口令爆破；OOB 需自建 collaborator；仅限授权目标使用。

---

## v11.0.0

### ✨ 新增检测模块（10 个）
- **HTTP 参数污染 (HPP)** `modules/hpp.py`：重复参数解析行为检测。
- **动词篡改 / 方法覆盖 / WebDAV** `modules/verbtamper.py`：X-HTTP-Method-Override 是否被解析、
  PROPFIND/PUT 等写方法是否开启（只读探测，不改资源）。
- **PHP 包装器 / LFI 向量** `modules/phpwrappers.py`：php://filter、data:// 是否被解析
  （用编码/无害标记判定，不读敏感文件、不执行代码）。
- **DOM XSS 静态分析** `modules/dom_xss.py`：在 JS 中查找「可控源 + 危险汇聚点」组合
  （location.hash → innerHTML/eval 等），只静态分析不执行。
- **CORS 高级绕过** `modules/cors_advanced.py`：null 源、子域信任、前/后缀匹配缺陷、
  明文源被信任等白名单绕过模式。
- **会话固定** `modules/session.py`：是否接受攻击者预置会话 ID 且不重新签发。
- **敏感页缓存** `modules/session.py`：敏感/个性化页面是否缺少 no-store/private 而可能被缓存。
- **WebSocket / 实时端点检测** `modules/websocket.py`：ws/wss、Socket.IO、SignalR 端点发现。
- **全站 PII/密钥深扫** `modules/pii.py`：把密钥/PII 正则应用到所有爬取页面（证据脱敏）。
- **安全头策略深度** `modules/header_policy.py`：Referrer-Policy、Permissions-Policy、
  COOP/COEP/CORP、限流头存在性。
- 另：GraphQL 深度模块新增「别名放大 DoS 面」检测。

### 📈 规则扩充（1500+）
- 敏感路径 671 → **747**（新增云/CI-CD/密钥管理/更多面板与接口路径）。
- 新增 YAML 模板包 `templates/products.yaml`（Consul/K8s/Docker Registry/Spring Gateway 等）。
- 内置检测规则/签名总量 **1520**，启动时如实显示，可继续用模板扩展。

### ⚙️ 优化与 Bug 修复
- **软 404 检测升级**：由「精确长度比对」改为 `difflib` **内容相似度**识别，两个随机探针
  校准、跨模块共享；既减少误报又补上漏报。exposure/dirbust 均改用共享实现。
- **`--max-requests` 请求预算**：新增 CLI 选项与请求层强制上限，超额自动跳过，控制扫描开销。
- **会话固定 Bug 修复**：扫描中途共享 Session 已持有会话 Cookie 导致取不到 Cookie 名；
  改为回退到 Cookie 罐读取，并修正「重签发」判定（回显原值也算未重签发）。
- 沿用 v9/v10 的 SSRF、SSI、反序列化等误报修复；模块异常隔离。
- 经实测：10 个新模块在无漏洞靶机上 **零误报**，在含对应漏洞的端点上均能正确检出
  （CORS 绕过 / PHP 包装器 / 方法覆盖 / WebDAV / HPP / DOM XSS / 会话固定 / WebSocket 已逐一验证）。

### ⛔ 刻意未实现（安全边界，一以贯之）
利用类功能不予实现。新模块（PHP 包装器、CORS 绕过、会话固定等）均只做**检测与加固提示**，
不读取敏感文件、不窃取跨源数据、不劫持会话、不构造任何利用链。

---

## v10.0.0

### ✨ 新增检测模块（17 个）—— 注入类漏洞覆盖趋于完整
- **NoSQL 注入** `modules/nosqli.py`：MongoDB 运算符/布尔差异 + 错误特征。
- **LDAP 注入** `modules/ldap_xpath.py`：LDAP 元字符 + 错误特征。
- **XPath 注入** `modules/ldap_xpath.py`：XPath 元字符 + 错误特征。
- **SSI 注入** `modules/ssi.py`：无害 printenv 探针（要求多个环境变量特征，低误报）。
- **EL/OGNL/SpEL 表达式注入** `modules/prototype.py`：算术求值 + 引擎错误特征。
- **原型链污染** `modules/prototype.py`：`__proto__`/constructor 探针。
- **邮件头注入** `modules/headerinj.py`：邮件参数换行注入。
- **CSV 公式注入** `modules/headerinj.py`：导出字段公式注入（仅在导出响应上判定）。
- **反序列化指示** `modules/deserial.py`：识别 Java/PHP/Python/.NET/Ruby 序列化特征（仅提示，不利用）。
- **源码泄露** `modules/sourcecode.py`：源码文件被当静态文件下载 + 首页 PHP 源码外泄。
- **调试端点** `modules/sourcecode.py`：pprof/expvar/debugbar/rails-info 等诊断端点暴露。
- **CSP 深度评估** `modules/csp.py`：缺失指令、可绕过白名单域、unsafe-inline 无 nonce 等。
- **Cookie 深度分析** `modules/csp.py`：__Host-/__Secure- 前缀、SameSite=None 无 Secure、过宽 Domain。
- **GraphQL 深度** `modules/graphql_deep.py`：字段建议泄露、GET 查询 CSRF、批处理放大。
- **JWT 高级分析** `modules/graphql_deep.py`：kid 注入面、jku/x5u 远程密钥、算法混淆（仅分析，不破解）。
- **OAuth/OIDC 配置** `modules/cachedeception.py`：宽松 redirect_uri、state/PKCE 提示。
- **Web 缓存欺骗** `modules/cachedeception.py`：伪静态后缀导致敏感页被缓存。

### 📈 规则扩充（1300+）
- 指纹规则 56 → **98**（新增大量 CMS/框架/服务器/WAF/CDN 签名）。
- 新增 YAML 模板包 `templates/tokens.yaml`、`templates/misconfig.yaml`。
- 内置检测规则/签名总量 **1391**，启动时如实显示，可继续用模板扩展。

### ⚙️ 优化与 Bug 修复（多轮）
- **共享探测缓存**：新增 `ScanContext.probe_cache` 与 `probe_get()`，exposure/apidocs/
  模板引擎的幂等路径探测共享缓存，去除跨模块重复请求，降低请求量与目标压力。
- **SSI 误报修复**：原签名含 `:`/`20` 等极易命中的字符会误报；改为只认多个服务器
  环境变量特征（需 ≥2 命中）。
- **反序列化 PHP 特征收紧**：只认结构化对象/数组前缀（`O:`/`a:`），不再把 JSON 误判。
- **调试端点判定逻辑修复**：无签名项在 200/405 下的判定统一，去除逻辑漏判。
- 沿用 v9 的 SSRF 误报修复；模块异常隔离，单模块出错不影响整体扫描。
- 经实测：新注入模块在无漏洞的靶机上 **零误报**，在有漏洞端点上均能正确检出。

### ⛔ 刻意未实现（安全边界，一以贯之）
利用类功能不予实现：自动 dump/反弹 Shell/Cookie 窃取/SSRF 读云元数据·内网·文件/
XXE 外带/口令·密钥爆破。反序列化、JWT、OAuth 等均只做**检测与加固提示**，不构造
任何利用链。

---

## v9.0.0

### ✨ 模板签名引擎（核心新增）
- **YAML 模板引擎** `core/template_engine.py` + `modules/nuclei.py`：nuclei 风格的
  声明式签名库，支持 status/word/regex/header 匹配器与 and/or 组合、多路径、
  负向匹配。内置 `templates/`（exposures/panels/cves 等）并支持 `--templates DIR`
  追加。**新增检测无需改代码**，只需新增 YAML 文件。引擎不执行模板中的任何代码。

### ✨ 新增检测模块（10+）
- **敏感路径暴露** `modules/exposure.py` + `core/data/exposures.py`：600+ 条公开已知
  敏感/配置/备份/面板路径（含备份文件模糊测试），软 404 基线 + 内容签名降噪。
- **JS 密钥/端点** `modules/jssecrets.py`：抓取外链 JS，检索硬编码密钥并提取隐藏接口。
- **API 文档发现** `modules/apidocs.py`：Swagger/OpenAPI/GraphQL/WSDL 等端点暴露检测。
- **前端安全** `modules/frontend.py`：SRI 缺失、混合内容、CSP 质量（unsafe-inline 等）。
- **缓存投毒指示** `modules/cachepoison.py`：非缓存键头反射检测（非破坏）。
- **版本漏洞提示** `modules/cve_version.py`：基于指纹版本比对已知高危版本并提示。
- **robots/well-known 情报** `modules/wellknown.py`：Disallow 敏感路径线索、sitemap、
  crossdomain 通配符、security.txt。
- **子域名接管指纹** `modules/takeover.py`：识别指向未认领第三方服务的接管风险。

### ⚙️ 优化与 Bug 修复
- **SSRF 误报修复**：v8 会把「参数回显了注入的 URL」这种单纯反射误判为 SSRF，
  且对 id/q 等非 URL 参数也触发。v9 只测试「URL 汇聚参数」（参数名属 URL 类或
  原值像 URL），并要求「服务端确实尝试请求」的连接错误特征，反射仅对 sink 参数
  标信息级。经实测 id/q 不再误报。
- **端口库扩充**：高危端口从约 35 增至 68（新增 SNMP/LDAP/rsync/RMI/NFS/etcd/
  AJP/Consul/Webmin/RabbitMQ/CouchDB 等）。
- **启动展示规则总量**：`total_checks()` 如实统计并显示内置规则/签名总数（1000+），
  避免夸大。
- 新增 `--templates` 参数与 `templates_dir` 配置项。

### ⛔ 刻意未实现（安全边界，与 v8 一致）
利用类功能不予实现：SQLi 自动 dump、命令注入反弹 Shell、XSS Cookie 窃取、
LFI 读取敏感文件/源码、SSRF 读云元数据/内网/文件、XXE 数据外带、JWT/口令爆破。
对应能力均以**检测版**提供。

---

## v8.0.0

### ✨ 新增检测模块（10 个）
- **指纹识别** `modules/fingerprint.py`：60+ 规则被动识别服务器 / 语言 /
  框架 / CMS / CDN / WAF / 前端库，结果供 CMS 专项等模块消费。
- **JWT 安全** `modules/jwt_check.py`：静态分析 alg=none、缺少 exp、
  敏感声明、弱对称算法提示（**不破解密钥、不伪造 token**）。
- **配置错误 / 点击劫持** `modules/misconfig.py`：frame 保护缺失、目录列表、
  调试模式与详细报错泄露。
- **CMS 专项** `modules/cms.py`：WordPress 用户枚举 / xmlrpc、Joomla 备份、
  ThinkPHP、Spring Boot Actuator、Apache Shiro 暴露面检测（**仅检测不利用**）。
- **CRLF 注入** `modules/crlf.py`：带内检测响应头注入（响应拆分）。
- **路径穿越** `modules/traversal.py`：编码 / 归一化绕过变体，仅确认漏洞存在。
- **XXE 注入** `modules/xxe.py`：带内实体展开检测（**不读文件、不外带**）。
- **SSRF** `modules/ssrf.py`：canary 注入检测（**不读云元数据 / 不探内网 / 不读文件**）。
- **Log4Shell** `modules/log4shell.py`：CVE-2021-44228 JNDI 探测标记注入
  （需自建 collaborator 观测回连确认；**不部署 JNDI 服务、不投递 payload**）。
- **子域名枚举** `modules/subdomain.py`：DNS 字典枚举攻击面（需网络与授权）。

### 🏗️ 新增基础设施
- **统一扫描引擎** `core/engine.py`：抽出单目标扫描主循环，供 CLI / 批量 /
  Web UI 共用，支持进度回调。
- **Web UI** `webui/app.py`：Flask + SSE 实时进度界面，`--web` 启动，
  在线查看结果与保存 HTML 报告（含授权确认）。
- **插件系统** `core/plugins.py` + `plugins/`：`--plugins DIR` 热加载自定义
  `BaseScanner` 子类；附示例插件。
- **批量 / 异步多目标** `core/batch.py`：`-f targets.txt` 用 asyncio 并发扫描
  多目标（`--concurrency N`），基于标准库、不依赖 aiohttp。
- **配置文件** `core/configfile.py` + `scanner.cfg.example`：`--config` 读取 INI，
  命令行参数优先级更高。
- 新增 `--canary` 参数统一带外探测域名；`--fast` 现同时跳过子域名 / Log4Shell。

### 🐛 Bug 修复
- **指纹版本误套**：CMS 的 meta generator 版本会被错误套用到 PHP / 语言 /
  服务器（如把 WordPress 5.8 显示成 "PHP 5.8"）。改为按来源精确取版本
  （PHP 取自 X-Powered-By、服务器取自 Server 头、generator 仅用于 CMS）。

### ⛔ 刻意未实现（安全边界）
以下「利用」类功能**不予实现**，因其会把「发现弱点」变为「实施攻击 / 窃取
数据 / 取得控制」：SQLi 自动 dump 数据库、命令注入反弹 Shell、XSS Cookie
窃取 payload、LFI 自动读取敏感文件 / 源码、SSRF 读云元数据 / 内网探测 / 文件
读取、XXE 数据外带、JWT 密钥爆破、弱口令爆破。对应能力均以**检测版**提供。

---

## v4.0.0

### 🐛 Bug 修复
- **SSL 旧版协议探测逻辑错误**：v3 中三个分支被固定成同一版本（TLS1.0），
  无法真正区分 SSLv3 / TLS1.0 / TLS1.1。v4 逐版本尝试握手，准确识别。
- **`datetime.utcnow()` 弃用**：改用 timezone-aware 的 `datetime.now(timezone.utc)`，
  修复证书有效期计算在 Python 3.12+ 的告警与潜在偏差。
- **HTML 报告可被注入（存储型 XSS）**：v3 将 finding 的 detail/evidence/url 直接拼进
  HTML。若目标反射了脚本并进入证据字段，打开报告即可能执行。v4 对所有动态字段
  统一 `html.escape`。
- **注入模块从不并发**：v3 为 SQLi/XSS/LFI/重定向传入了 `threads` 但从未使用，
  全部串行，极慢。v4 通过共享线程池并发测试。
- **只测猜测的参数名**：v3 忽略了目标 URL 里已有的参数（最重要的测试面）。
  v4 由爬虫发现真实参数与表单再测试。

### ✨ 新功能
- **爬虫模块**（`modules/crawler.py`）：BFS 爬取同源页面，发现带参 URL 与表单，
  作为注入点供各主动模块测试（支持 `--max-urls` / `--max-depth` / `--no-crawl`）。
- **HTTP 方法检测**（`modules/methods.py`）：探测 PUT/DELETE/TRACE/CONNECT 与 WebDAV。
- **GraphQL introspection 检测**（`modules/graphql.py`）：识别对外开放的 introspection。
- **Host 头注入检测**（`modules/hostheader.py`）：Host / X-Forwarded-Host 信任问题。
- **被动模式** `--passive`：只运行非侵入式检测，不注入 payload、不做端口扫描。
- **作用域护栏** `--scope`：限制可扫描主机；默认锁定目标主机，越界请求自动跳过。
- **授权确认**：交互式运行时要求确认已获授权（`-y/--yes` 可跳过用于自动化）。
- **负责任扫描**：`--delay` / `--jitter` / `--rate` 控制请求速率，降低目标负载。
- **失败重试**：`--retries` 指数退避重试瞬时网络错误。
- **风险评分**：0–100 综合评分与等级，展示于终端与各报告。
- **修复建议**：每类问题附带整改建议，写入 HTML / Markdown / JSON / CSV。
- **多格式报告**：新增 Markdown (`--md`) 与 CSV (`--csv`) 导出。
- **文件日志** `--log`、静默模式 `-q`、`--no-color`、`--random-agent`、`--verify-ssl`。
- **软 404 校准**：目录枚举先测不存在路径的响应，过滤 wildcard 200 误报。
- **端口 banner 抓取**：提升服务识别准确性。
- **单元测试**：`tests/test_units.py` 覆盖解析、作用域、去重、评分等纯函数。

### 🏗 重构与优化
- 统一 `ScanConfig` 配置对象 + `ScanContext` 运行时上下文，替代到处传 `**kwargs`。
- 基线响应缓存，避免重复抓取首页。
- 结果自动去重；`requests.Session` 连接池调优。
- 默认不再自动落地 HTML 报告（改为 `--auto-report` 显式开启）。
- 支持 `python -m webscanner`。

### ⚠️ 说明
本工具是**检测/评估**工具：它探测漏洞是否存在并给出整改建议，不包含任何
利用、提权、数据窃取或持久化功能。仅供已获书面授权的渗透测试与安全研究使用。
