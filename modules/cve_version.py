"""
版本已知漏洞提示模块（被动 / 信息级）
Author: 火柴 | GitHub: huocai250

基于指纹识别得到的组件与版本，比对已知 CVE 的**实际影响版本
范围**，给出「该版本存在已知 CVE」的提示（不做利用，也不保证
一定可利用，需人工核实）。

此前规则是「小于某版本一律报」：Apache < 2.4.51 全报
CVE-2021-42013，但该 CVE 只影响 2.4.49/2.4.50，2.4.48 及更早
根本不在影响范围——报了就是假阳性。现按 CVE 的真实影响区间：
exact（仅列出的版本）/ range [lo, hi) / lt（低于即受影响，
仅用于 EOL 类）。
"""
import re
from core.scanner import BaseScanner
from core.colors import log


def _parse(v):
    """版本字符串 -> 数字元组；至少 major.minor 才可信。

    指纹只抓到 "2" 这种残缺版本时返回 None（不据此报 CVE）。
    """
    parts = [int(x) for x in re.findall(r"\d+", str(v or ""))][:4]
    if len(parts) < 2:
        return None
    return tuple(parts + [0] * (4 - len(parts)))


def _cmp(a, b):
    pa, pb = _parse(a), _parse(b)
    if pa is None or pb is None:
        return None
    return (pa > pb) - (pa < pb)


def _lt(v, ceiling):
    c = _cmp(v, ceiling)
    return c is not None and c < 0


# name -> [(kind, versions, cve_desc, severity)]
#   exact: versions 为受影响版本元组；range: (lo, hi) 即 [lo, hi)；
#   lt:    versions 为上限版本字符串（EOL 类，低于即提示）
KNOWN = {
    # CVE-2021-23017：0.6.18 ~ 1.20.0（1.20.1/1.21.0 修复）
    "nginx": [("range", ("0.6.18", "1.20.1"),
               "CVE-2021-23017 DNS resolver 堆溢出", "HIGH")],
    # CVE-2021-41773 / CVE-2021-42013：仅 2.4.49、2.4.50
    "apache": [("exact", ("2.4.49", "2.4.50"),
                "CVE-2021-41773/CVE-2021-42013 路径穿越/RCE"
                "（仅影响 2.4.49/2.4.50）", "HIGH")],
    # 1.1.0 及更早分支均已停止安全维护
    "openssl": [("lt", "1.1.1",
                 "已停止安全维护的 OpenSSL 分支，存在多个已知 CVE",
                 "MEDIUM")],
    # 8.0 及更早已停止安全维护
    "php": [("lt", "8.1.0", "8.0 及以下已停止安全维护", "MEDIUM")],
    "wordpress": [("lt", "5.8.3", "旧版本存在多个已披露漏洞", "MEDIUM")],
    # CVE-2020-11022/11023：1.2 ~ 3.4.x（3.5.0 修复）
    "jquery": [("range", ("1.2.0", "3.5.0"),
                "CVE-2020-11022/11023 jQuery XSS", "MEDIUM")],
    # CVE-2019-8331：Bootstrap 3.x < 3.4.1、4.x < 4.3.1
    "bootstrap": [("range", ("3.0.0", "3.4.1"),
                   "CVE-2019-8331 Bootstrap XSS", "LOW"),
                  ("range", ("4.0.0", "4.3.1"),
                   "CVE-2019-8331 Bootstrap XSS", "LOW")],
    # Ghostcat CVE-2020-1938：9.0.0~9.0.30 / 8.5.0~8.5.50 / 7.0.0~7.0.99
    "tomcat": [("range", ("9.0.0", "9.0.31"),
                "CVE-2020-1938 Ghostcat AJP 文件读取", "HIGH"),
               ("range", ("8.5.0", "8.5.51"),
                "CVE-2020-1938 Ghostcat AJP 文件读取", "HIGH"),
               ("range", ("7.0.0", "7.0.100"),
                "CVE-2020-1938 Ghostcat AJP 文件读取", "HIGH")],
    # Spring4Shell CVE-2022-22965 对应 Boot 2.6.0~2.6.5 / 2.5.0~2.5.11
    "spring boot": [("range", ("2.6.0", "2.6.6"),
                     "CVE-2022-22965 Spring4Shell（需 JDK9+ 等条件）",
                     "HIGH"),
                    ("range", ("2.5.0", "2.5.12"),
                     "CVE-2022-22965 Spring4Shell（需 JDK9+ 等条件）",
                     "HIGH")],
    "drupal": [("lt", "9.2.0", "旧版本存在多个已披露漏洞", "MEDIUM")],
}


def match_rule(version: str, rule) -> bool:
    """单条规则是否命中该版本。"""
    kind, versions = rule[0], rule[1]
    parsed = _parse(version)
    if parsed is None:
        return False
    if kind == "exact":
        return any(parsed == _parse(v) for v in versions)
    if kind == "range":
        lo, hi = versions
        return _parse(lo) <= parsed < _parse(hi)
    if kind == "lt":
        return parsed < _parse(versions)
    return False


def rules_for(name: str, version: str) -> list:
    """某组件某版本命中的全部规则。"""
    return [rule for rule in KNOWN.get((name or "").lower(), [])
            if match_rule(version, rule)]


def _describe(rule) -> str:
    kind, versions = rule[0], rule[1]
    if kind == "exact":
        return "仅影响 " + "/".join(versions)
    if kind == "range":
        return f"影响 {versions[0]} ~ <{versions[1]}"
    return f"建议升级到 ≥ {versions}"


class CVEVersionScanner(BaseScanner):
    name = "cveversion"
    passive = True

    def run(self):
        fps = [f for f in self.ctx.fingerprints if f.get("version")]
        if not fps:
            return
        log("INFO", "已知版本漏洞提示（基于指纹版本比对）...")
        for f in fps:
            for rule in rules_for(f["name"], f["version"]):
                _kind, _versions, desc, sev = rule
                log("VULN", f"[版本漏洞] {f['name']} {f['version']}: {desc}")
                self.add("信息泄露", sev,
                         f"{f['name']} {f['version']}：{desc}"
                         f"（{_describe(rule)}，请人工核实）",
                         evidence=f"{f['name']}/{f['version']}",
                         url=self.target, confidence="信息")
