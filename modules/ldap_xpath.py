"""
LDAP / XPath 注入检测模块（主动）
Author: 火柴 | GitHub: huocai250

通过注入 LDAP/XPath 元字符并观测错误特征或响应差异来判断是否存在注入。
仅检测，不做数据枚举。

基线比对：先取原始参数响应，只认基线里没有、探针新触发的错误
签名；签名表也只留专有特征（此前 "protocol error" 等通用词
在普通页面出现即报 HIGH）。
"""
from core.baseline import new_pattern_hits
from core.scanner import BaseScanner
from core.colors import log
from utils.http import build_url

# 只留 LDAP 专有签名
LDAP_ERRORS = [
    r"LDAP: error code \d+", r"\[LDAP: error code",
    r"javax\.naming\.(NameNotFound|InvalidName|Authentication)Exception",
    r"LDAPException", r"com\.sun\.jndi\.ldap", r"Invalid DN syntax",
    r"Bad search filter", r"ldap_search\(\).*failed",
    r"org\.springframework\.ldap\.[A-Za-z.]*Exception",
]
XPATH_ERRORS = [
    r"XPathException", r"MS\.Internal\.Xml", r"Unknown error in XPath",
    r"org\.apache\.xpath", r"A closing bracket expected in",
    r"xmlXPathEval", r"SimpleXMLElement::xpath",
    r"Expression must evaluate to a node-set",
    r"System\.Xml\.XPath",
]

LDAP_PARAMS = ["user", "username", "uid", "login", "name", "search", "cn", "dn"]
XPATH_PARAMS = ["id", "user", "name", "search", "q", "query", "path", "xml", "node"]

LDAP_PAYLOADS = ("*", "*)(uid=*", "*)(|(uid=*))", "admin)(&)", "\\", "*()|&")
XPATH_PAYLOADS = ("'", '"', "' or '1'='1", "'] | //* | //*['",
                  "count(//*)", "1' and '1'='2")


def _send(scanner, url, method, params):
    if method == "POST":
        return scanner.post(url, data=params)
    return scanner.get(build_url(url, params))


def _baseline_text(scanner, url, method, params):
    """原始参数的基线响应；取不到返回 None（无基线不报，避免误报）。"""
    r = _send(scanner, url, method, dict(params))
    return None if r is None else (r.text or "")


class _ErrorBasedScanner(BaseScanner):
    """报错型注入共用流程：基线比对后才报。"""
    payloads = ()
    errors = ()
    category = ""
    label = ""

    def _test(self, target):
        url, method, params, pname = target
        base_text = _baseline_text(self, url, method, params)
        if base_text is None:
            return None
        for payload in self.payloads:
            test = dict(params)
            test[pname] = payload
            r = _send(self, url, method, test)
            if r is None or not r.text:
                continue
            hits = new_pattern_hits(self.errors, r.text, base_text)
            if hits:
                log("VULN", f"[{self.label}注入] 参数 {pname}")
                self.add(self.category, "HIGH",
                         f"参数 '{pname}' 触发 {self.label} 错误，"
                         f"疑似 {self.label} 注入",
                         evidence=f"payload={payload} 新触发签名 "
                                  f"'{hits[0]}' @ {url}",
                         url=url, confidence="疑似")
                return f"{pname}@{url}"
        return None


class LDAPInjectionScanner(_ErrorBasedScanner):
    name = "ldapi"
    passive = False
    payloads = LDAP_PAYLOADS
    errors = LDAP_ERRORS
    category = "LDAP 注入"
    label = "LDAP"

    def run(self):
        log("INFO", "LDAP 注入检测（元字符 + 错误特征，并发）...")
        targets = self.injection_targets(LDAP_PARAMS)
        self.map(self._test, targets)


class XPathInjectionScanner(_ErrorBasedScanner):
    name = "xpathi"
    passive = False
    payloads = XPATH_PAYLOADS
    errors = XPATH_ERRORS
    category = "XPath 注入"
    label = "XPath"

    def run(self):
        log("INFO", "XPath 注入检测（元字符 + 错误特征，并发）...")
        targets = self.injection_targets(XPATH_PARAMS)
        self.map(self._test, targets)
