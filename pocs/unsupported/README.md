# pocs/unsupported — 引擎暂不支持的模板

这里存放**没有 `http:`/`requests:` 段**的上游 nuclei 模板：它们依赖
`javascript:`（nuclei JS 运行时）或 `headless:`（无头浏览器）协议，
本引擎（core/poc_engine.py）只执行 HTTP 模板，放在 `pocs/nuclei/`
里也永远跑不了，只会虚增模板总数、让 `tools/poc_lint.py` 报 error。

因此把它们从 `pocs/nuclei/` 移到这里保留：

- 不进 `pocs/index.json`（build_poc_index 只扫 nuclei + builtin）
- 不在 poc_lint 默认校验范围
- `tools/update_pocs.py` 只同步含 http 段的模板，不会把它们加回 nuclei/

当前 5 个：

| 模板 | 协议 | 说明 |
|---|---|---|
| cves/2021/CVE-2021-2135 | javascript | WebLogic T3/IIOP 反序列化 RCE |
| cves/2022/CVE-2022-0776 | headless | RevealJS postMessage XSS（需读 Reveal.VERSION） |
| cves/2022/CVE-2022-26263 | headless | 用友 U8 DOM XSS |
| cves/2026/CVE-2026-34486 | javascript | Tomcat Tribes 反序列化 RCE |
| cves/2026/CVE-2026-50751 | javascript | Check Point IKEv1 认证绕过 |

将来引擎支持 javascript/headless 协议时，把文件移回 `pocs/nuclei/`
对应路径并重建索引即可。
