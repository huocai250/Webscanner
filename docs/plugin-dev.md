# 插件与 PoC 模板开发指南

Webscanner 有两条扩展路线：**Python 插件**（写检测逻辑）和 **YAML PoC 模板**
（声明式请求 + 匹配器，nuclei 兼容）。能用模板表达的优先用模板；
需要多步交互、状态判断、并发爆破的用插件。

---

## 一、Python 插件

### 加载方式

把 `.py` 文件放进任意目录，运行时指定 `--plugins 目录`，其中所有继承
`core.scanner.BaseScanner` 的类会被自动发现并纳入扫描计划
（实现见 `core/plugins.py`，示例见 `plugins/example_plugin.py`）：

```bash
python main.py https://example.com --plugins plugins
```

约定：

- 文件名以 `_` 开头的文件会被跳过（放辅助模块用）。
- 插件类必须定义在本文件内（import 进来的 BaseScanner 子类不会被重复加载）。
- 加载失败只打 WARN，不中断扫描。

### 最小插件

```python
"""检测 /.git/config 泄露"""
from core.scanner import BaseScanner
from core.colors import log


class GitConfigScanner(BaseScanner):
    name = "git_config"     # 唯一名称，可用 --skip git_config 跳过
    passive = True          # True=非侵入式，被动模式（--passive）下也会运行

    def run(self):
        log("INFO", "[插件] 检测 .git/config 泄露...")
        r = self.get(self.url(".git/config"))
        if r and r.status_code == 200 and "[core]" in (r.text or ""):
            self.add("敏感信息泄露", "HIGH", ".git/config 可公开访问",
                     evidence=(r.text or "")[:200], url=r.url)
```

### BaseScanner 提供的 API

| API | 说明 |
|---|---|
| `self.get/post/put/patch/delete(url, **kw)` | 统一请求入口：自动做作用域校验、限速、礼貌延迟、失败重试、报文取证。**不要**直接用 `requests` 发请求，否则绕过作用域与限速护栏 |
| `self.request(method, url, **kw)` | 任意方法；返回 `requests.Response` 或 `None`（作用域外/预算耗尽/网络失败） |
| `self.url(path)` | 拼目标 URL：`self.url("admin/login")` |
| `self.add(category, severity, detail, evidence="", url="", confidence="确认", tag=None)` | 上报发现。severity ∈ `CRITICAL/HIGH/MEDIUM/LOW/INFO`；confidence ∈ `确认/疑似/信息`；`tag` 用于跨模块语义去重（同 tag 只留高等级）；低于 `--min-severity` 的发现会被自动过滤 |
| `self.map(fn, items, workers=None)` | 并发执行 fn，返回非 None 结果列表（线程数默认 `--threads`） |
| `self.baseline(url=None)` | 带缓存的基线响应，避免重复抓首页 |
| `self.probe_get(url)` | 跨模块共享缓存的幂等 GET，批量路径探测用 |
| `self.snapshot(url=None)` | 响应指纹缓存（status/length/digest/标题） |
| `self.calibrate_soft404()` / `self.is_soft404(resp)` | 软 404 校准与判定，路径类检测务必先校准再判，避免假阳性 |
| `self.injection_targets(common_params)` | 爬虫发现的注入点列表 `(url, method, params, param_name)` |
| `self.config` / `self.ctx` / `self.result` | 配置、共享上下文（指纹/注入点/战利品仓库）、结果集 |
| `self.target` / `self.timeout` / `self.threads` | 目标根 URL、超时、已收敛的线程数 |

线程模型：插件的 `run()` 在主流程或模块并行池中执行；内部并发请用
`self.map()`。每个线程自动拿到独立 cookie jar 的会话（连接池全扫描共享），
不用自己管理 Session。

### 版本兼容

- 插件只依赖 `core.scanner.BaseScanner`、`core.colors.log` 这两个稳定入口；
  不要 import `modules/*` 的内部实现。
- `name` 与内置模块重名时可用 `--skip` 一并跳过，但建议取唯一名。
- 新增发现分类时，报告的 OWASP 映射与修复建议按分类名查表
  （`core/categories.py`、`core/remediation.py`），未登记的分类也能正常
  出报告，只是没有映射/建议——提交插件时建议一并登记。

---

## 二、YAML PoC 模板

模板放在 `pocs/builtin/`（自研）或通过 `--pocs 目录` 追加；上游
nuclei-templates 同步在 `pocs/nuclei/`。运行时优先读预解析索引
`pocs/index.json`，改完模板记得重建索引（见下）。

### 最小模板

```yaml
id: my-example-panel                  # 全库唯一，小写连字符
info:
  name: Example 管理面板暴露
  author: yourname
  severity: medium                   # critical/high/medium/low/info
  category: 面板暴露                  # 报告分类（可选）
  description: 未授权可访问管理面板。
  tags: panel,exposure               # 逗号分隔，可用 --poc-tags 筛选
  metadata:
    product: [example]               # 指纹匹配：命中指纹时自动参与扫描
http:
  - method: GET
    path:
      - "{{BaseURL}}/example-admin"
    matchers-condition: and          # and/or，缺省 or
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["Example Admin Console"]
        part: body                   # body/header/all
```

引擎支持的 matcher 类型：`word`、`regex`、`status`、`size`、`header`、`dsl`。
注意：

- **只有 status/size 的弱匹配器**在软 404/捕获式站点上会被引擎直接判为
  不命中（防假阳性），务必再加一个 word/regex 强匹配器。
- `code/javascript/tcp/udp/dns/headless` 等协议段引擎不执行，含这些段的
  模板永远不会跑，不要收录。
- 变量：`{{BaseURL}}`、`{{interactsh-url}}`（需 `--canary`）、
  extractors 提取的变量可供后续请求引用。

### 提交前校验（poc_lint）

```bash
python tools/poc_lint.py path/to/my-template.yaml   # 单个/多个文件或目录
python tools/poc_lint.py                            # 全库（builtin + nuclei）
python tools/poc_lint.py --strict                   # warning 也算失败
```

校验 id 唯一性、severity 合法性、请求段完整性、matcher 类型与正则可编译性、
弱匹配器与不支持协议告警。ERROR 退出码 1。
（注：上游 nuclei 库目前有少量既有问题会被报出，属上游模板本身的问题；
自研模板放 `pocs/builtin/`，该目录应保持 0 error。）

### 重建索引

改完 `pocs/` 下任何模板后：

```bash
python tools/build_poc_index.py
```

### 增量更新上游模板

```bash
python main.py --update-pocs                        # git 拉取上游并同步
python tools/update_pocs.py --from /path/to/nuclei-templates          # 本地源
python tools/update_pocs.py --from /path/to/nuclei-templates --dry-run # 只看差异
```

同步口径：只收含 `http:`/`requests:` 段的模板，跳过
`default-logins/`、`token-spray/`；按内容哈希增量复制新增/变更、
删除上游已删文件；同步后自动重建索引并跑 poc_lint。

**本地补丁保留**：对上游模板的本地修正（severity 定级、正则改写等）
记录在 `pocs/local-patches.json`（基线文本+哈希+diff）。同步时上游未变
则保留本地版；上游变了做三方合并自动重放补丁；改同一处冲突时保留
本地版并汇报（退出码 1），人工合并后重跑记录命令。本地删除/新增的
模板也不会被同步加回/删掉。改完模板后记录一次：

```bash
python tools/update_pocs.py --from /path/to/nuclei-templates --record-patches
# 放弃全部本地补丁、完全以上游为准（慎用）：
python tools/update_pocs.py --from /path/to/nuclei-templates --force-upstream
```
