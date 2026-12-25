"""
HTTP 参数污染 (HPP) 检测模块（主动，只观测解析行为）
Author: 火柴 | GitHub: huocai250

发送同名重复参数，观察后端解析行为（取首/取尾/拼接/全取/数组），并
对比不同传参形态下同一参数的解析是否一致：

  * dup        ?a=va&a=vb            标准重复参数
  * dup_swap   ?a=vb&a=va            交换顺序，确认「取首/取尾」而非巧合
  * semicolon  ?a=va;a=vb            分号分隔（部分框架/WAF 识别差异）
  * array      ?a[]=va&a[]=vb        数组记法（PHP/Rails 等）
  * encoded    ?a=va&%61=vb          参数名 URL 编码（WAF 与后端解码差异）
  * body_dup   POST 表单同名重复     仅表单注入点、且非 no-exploit 时
  * query_body ?a=va + 表单 a=vb     查询串与请求体的优先级

当不同组件（WAF/网关 vs 后端、或不同形态之间）解析不一致时，可被用于
绕过校验/WAF 或改变业务逻辑。此处只做**解析行为检测与提示**：探针值是
无害的字母标记，不带任何注入载荷；POST 只对爬虫发现的表单注入点发
标记值，passive / no-exploit（config.exploit=False）时不发 POST。
"""
from urllib.parse import quote

from core.categories import Category
from core.colors import log
from core.scanner import BaseScanner
from utils.http import build_url

VA, VB = "wvsHPPaaa", "wvsHPPbbb"

# 传参形态（registry.PAYLOAD_TABLE 统计本常量）
VARIANTS = ("dup", "dup_swap", "semicolon", "array", "encoded",
            "body_dup", "query_body")

# 解析行为 -> 中文说明
BEHAVIORS = {
    "first": "仅取第一个值",
    "last": "仅取最后一个值",
    "both": "两值均被处理（可能拼接/全取）",
    "concat": "两值被拼接成一个值",
    "none": "两值均未出现在响应中",
}


def classify_behavior(body, va=VA, vb=VB):
    """根据响应正文判断重复参数的解析行为（纯函数）。

    concat 优先于 both：va+vb / va,vb / va;vb 这类紧挨拼接说明后端
    把多值合并成一个字符串，与「两处分别回显」风险不同。
    """
    body = body or ""
    has_a, has_b = va in body, vb in body
    if has_a and has_b:
        for sep in ("", ",", ";", "|", " "):
            if f"{va}{sep}{vb}" in body or f"{vb}{sep}{va}" in body:
                return "concat"
        return "both"
    if has_a:
        return "first"
    if has_b:
        return "last"
    return "none"


def build_dup_url(url, params, pname, variant="dup", va=VA, vb=VB):
    """构造某种形态的重复参数 URL（其余参数保持原样）。"""
    base = build_url(url, {k: v for k, v in (params or {}).items()
                           if k != pname})
    sep = "&" if "?" in base else "?"
    name = quote(str(pname), safe="")
    if variant == "dup":
        query = f"{name}={va}&{name}={vb}"
    elif variant == "dup_swap":
        query = f"{name}={vb}&{name}={va}"
    elif variant == "semicolon":
        query = f"{name}={va};{name}={vb}"
    elif variant == "array":
        query = f"{name}[]={va}&{name}[]={vb}"
    elif variant == "encoded":
        # 参数名首字符百分号编码：%61 == 'a'。后端解码后同名，
        # 只做字符串匹配的 WAF 规则可能漏掉第二个。
        encoded = "".join(f"%{ord(c):02x}" for c in str(pname)[:1]) \
            + quote(str(pname)[1:], safe="")
        query = f"{name}={va}&{encoded}={vb}"
    else:
        raise ValueError(f"未知 HPP 形态: {variant}")
    return f"{base}{sep}{query}"


def _swap_behavior(behavior):
    """dup_swap 的结果换算回 dup 视角：swap 下取首 == 原顺序取尾。"""
    return {"first": "last", "last": "first"}.get(behavior, behavior)


class HTTPParamPollutionScanner(BaseScanner):
    name = "hpp"
    passive = False

    MAX_TARGETS = 40           # 最多测 40 个 (url, 参数) 组合

    def run(self):
        log("INFO", "HTTP 参数污染 (HPP) 检测...")
        if getattr(self.config, "passive", False):
            log("INFO", "  被动模式跳过参数污染探测")
            return
        targets, seen = [], set()
        for ip in self.ctx.injection_points:
            method = (ip.get("method") or "GET").upper()
            if method not in ("GET", "POST"):
                continue
            for pname in ip.get("params") or {}:
                key = (ip["url"], method, pname)
                if key not in seen:
                    seen.add(key)
                    targets.append((ip["url"], method,
                                    dict(ip["params"]), pname))
        if not targets:
            log("INFO", "  无 GET/POST 参数可测")
            return
        self.map(self._test, targets[:self.MAX_TARGETS])

    # ---- 单参数全形态测试 --------------------------------------------
    def _test(self, target):
        url, method, params, pname = target
        if method == "POST":
            return self._test_post(url, params, pname)
        return self._test_get(url, params, pname)

    def _test_get(self, url, params, pname):
        # 单值基线：参数不参与输出则解析行为无从观测
        single = dict(params)
        single[pname] = VA
        r1 = self.get(build_url(url, single))
        if r1 is None or VA not in (r1.text or ""):
            return None

        behaviors = {}
        for variant in ("dup", "dup_swap", "semicolon", "array", "encoded"):
            resp = self.get(build_dup_url(url, params, pname, variant))
            if resp is None or not resp.text:
                continue
            behavior = classify_behavior(resp.text)
            if variant == "dup_swap":
                behavior = _swap_behavior(behavior)
            if behavior != "none":
                behaviors[variant] = behavior
        return self._report(url, pname, behaviors)

    def _test_post(self, url, params, pname):
        # POST 表单重复参数可能触达业务逻辑：no-exploit 时只做 GET 观测，
        # 不向表单发任何东西（标记值也不发）。
        if not getattr(self.config, "exploit", True):
            return None
        single = [(k, VA if k == pname else v) for k, v in params.items()]
        r1 = self.post(url, data=single)
        if r1 is None or VA not in (r1.text or ""):
            return None

        behaviors = {}
        # body_dup：表单体内同名重复
        dup = [(k, v) for k, v in params.items() if k != pname]
        dup += [(pname, VA), (pname, VB)]
        resp = self.post(url, data=dup)
        if resp is not None and resp.text:
            behavior = classify_behavior(resp.text)
            if behavior != "none":
                behaviors["body_dup"] = behavior
        # query_body：查询串 va vs 表单 vb，看哪边优先
        qurl = build_url(url, {pname: VA})
        resp = self.post(qurl, data=[(pname, VB)])
        if resp is not None and resp.text:
            behavior = classify_behavior(resp.text)
            if behavior != "none":
                # first=查询串优先，last=请求体优先（与 dup 视角一致）
                behaviors["query_body"] = behavior
        return self._report(url, pname, behaviors)

    # ---- 汇总判定 ------------------------------------------------------
    def _report(self, url, pname, behaviors):
        if not behaviors:
            return None
        distinct = set(behaviors.values())
        # 形态之间解析不一致 = 前后端/WAF 差异面，风险最高；
        # 拼接/全取次之；一致的取首/取尾只是行为记录。
        if len(distinct) > 1:
            severity, confidence = "LOW", "疑似"
            summary = "不同传参形态下解析不一致（疑似前后端解析差异）"
        elif distinct & {"both", "concat"}:
            severity, confidence = "LOW", "疑似"
            summary = BEHAVIORS[next(iter(distinct))]
        else:
            severity, confidence = "INFO", "信息"
            summary = BEHAVIORS[next(iter(distinct))]
        detail = "；".join(f"{v}={BEHAVIORS[b]}"
                           for v, b in sorted(behaviors.items()))
        log("VULN" if severity == "LOW" else "INFO",
            f"[HPP] 参数 {pname}：{summary}")
        self.add(Category.HPP, severity,
                 f"参数 '{pname}' 重复传参时{summary}；"
                 "若前后端解析规则不一致，可用于绕过校验/WAF",
                 evidence=f"{detail} @ {url}",
                 url=url, confidence=confidence,
                 tag=f"hpp:{url}:{pname}")
        return f"{pname}@{url}"
