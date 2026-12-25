"""
NoSQL 注入检测模块（主动）
Author: 火柴 | GitHub: huocai250

针对 MongoDB 等 NoSQL 后端，注入运算符/布尔差异 payload，通过错误特征或
真假 payload 的响应差异判断是否存在 NoSQL 注入。仅检测，不做数据提取。
"""
from core.baseline import new_pattern_hits
from core.scanner import BaseScanner
from core.colors import log
from utils.http import build_url

# 错误特征（应用把 NoSQL 报错回显）——只留 NoSQL 专有签名：
# 此前 "unexpected token" / "failed to parse" / "Cannot read
# properties" 是通用 JS 报错，任何前端错误页都报 HIGH。
ERROR_SIGNS = [
    r"MongoError", r"MongoServerError", r"BSONError",
    r"CastError: Cast to .* failed", r"MongoParseError",
    r"unknown operator: \$", r"\$where.*(not allowed|is not a function)",
    r"E11000 duplicate key", r"MongoNetworkError", r"mongoose.*CastError",
]

# (真 payload, 假 payload) —— 布尔差异检测
BOOL_PAIRS = [
    ("[$ne]=wvs_nomatch", "[$eq]=wvs_nomatch"),
    ("' || '1'=='1", "' || '1'=='2"),
    ("'||1==1//", "'||1==2//"),
]

NOSQL_PARAMS = ["id", "user", "username", "name", "email", "search", "q",
                "filter", "query", "uid", "userid", "login"]


class NoSQLiScanner(BaseScanner):
    name = "nosqli"
    passive = False

    def run(self):
        log("INFO", "NoSQL 注入检测（错误特征 + 布尔差异，并发）...")
        targets = self.injection_targets(NOSQL_PARAMS)
        self.map(self._test, targets)

    def _test(self, target):
        url, method, params, pname = target
        # 基线：原始参数响应。页面本身带 Mongo 报错文案时不算注入。
        base_r = self._send(url, method, params, pname,
                            params.get(pname, "1"))
        if base_r is None:
            return None
        base_text = base_r.text or ""
        # 1) 错误特征（只认基线没有、探针新触发的签名）
        for payload in ("'\"{}[]", "[$ne]=1", "{\"$gt\":\"\"}"):
            r = self._send(url, method, params, pname, payload)
            if r is not None and r.text:
                hits = new_pattern_hits(ERROR_SIGNS, r.text, base_text)
                if hits:
                    log("VULN", f"[NoSQL注入] 参数 {pname}（错误特征）")
                    self.add("NoSQL 注入", "HIGH",
                             f"参数 '{pname}' 触发 NoSQL 错误，疑似 NoSQL 注入",
                             evidence=f"payload={payload} 新触发签名 "
                                      f"'{hits[0]}' @ {url}",
                             url=url, confidence="疑似")
                    return f"{pname}@{url}"
        # 2) 布尔差异
        base = self._send(url, method, params, pname, "wvs_baseline_val")
        if base is None:
            return None
        blen = len(base.text or "")
        for ptrue, pfalse in BOOL_PAIRS:
            if not self._bool_diff(url, method, params, pname,
                                   ptrue, pfalse, blen):
                continue
            # 二次确认：动态页面（时间戳/推荐位）长度抖动只出现一次，
            # 真布尔差异必须可复现
            if not self._bool_diff(url, method, params, pname,
                                   ptrue, pfalse, blen):
                continue
            if True:
                log("VULN", f"[NoSQL注入] 参数 {pname}（布尔差异）")
                self.add("NoSQL 注入", "MEDIUM",
                         f"参数 '{pname}' 对 NoSQL 运算符呈现布尔差异，疑似注入",
                         evidence=f"true/false 长度差异 @ {url}", url=url,
                         confidence="疑似")
                return f"{pname}@{url}"
        return None

    def _bool_diff(self, url, method, params, pname, ptrue, pfalse,
                   blen) -> bool:
        """真/假 payload 布尔差异：假应接近无匹配基线，真应明显不同。"""
        rt = self._send(url, method, params, pname, ptrue, raw_kv=True)
        rf = self._send(url, method, params, pname, pfalse, raw_kv=True)
        if rt is None or rf is None:
            return False
        lt, lf = len(rt.text or ""), len(rf.text or "")
        return (abs(lt - lf) > 40 and abs(lt - blen) > 40
                and abs(lf - blen) <= max(40, blen // 10))

    def _send(self, url, method, params, pname, payload, raw_kv=False):
        test = dict(params)
        if raw_kv and payload.startswith("["):
            # 形如 param[$ne]=x，需要改写 key
            test.pop(pname, None)
            key = pname + payload.split("=")[0]
            val = payload.split("=", 1)[1] if "=" in payload else ""
            test[key] = val
        else:
            test[pname] = payload
        if method == "POST":
            return self.post(url, data=test)
        return self.get(build_url(url, test))
