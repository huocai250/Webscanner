"""基线比对助手：签名命中必须「基线没有、探针才有」才算数。

此前多个注入模块只看探针响应里有没有关键词：页面本身带
``49`` / ``protocol error`` / SQL 报错文案（文档页、错误页模板、
SPA 兜底页）时，没注入也报 CRITICAL/HIGH。这里统一三件事：

1. ``new_pattern_hits``：只认基线里不存在、探针里新出现的签名；
2. ``random_product``：SSTI/EL 用随机四位数乘法验证，乘积是
   7~8 位数，页面里天然出现的概率可忽略（``7*7=49`` 不行）；
3. ``confirm_arith``：同一语法连打两组随机乘法都求值正确、
   且乘积不在基线里、探针未被原样回显，才确认模板注入。
"""
from __future__ import annotations

import re
import secrets


def new_pattern_hits(patterns, body: str, baseline: str = "") -> list:
    """返回在 body 中命中、但基线 baseline 中未命中的签名列表。"""
    body = body or ""
    baseline = baseline or ""
    hits = []
    for pattern in patterns or []:
        try:
            if re.search(pattern, body, re.I) and not re.search(
                    pattern, baseline, re.I):
                hits.append(pattern)
        except re.error:
            continue
    return hits


def new_sign_hits(signs, body: str, baseline: str = "") -> list:
    """同上，但 signs 是普通子串（SSI 环境变量名等）。"""
    body = body or ""
    baseline = baseline or ""
    return [s for s in (signs or []) if s in body and s not in baseline]


def random_product() -> tuple:
    """随机四位数乘法 (a, b, a*b)；乘积 7~8 位，不与因子重叠。"""
    for _ in range(20):
        a = 1000 + secrets.randbelow(9000)
        b = 1000 + secrets.randbelow(9000)
        if a == b:
            continue
        product = a * b
        # 乘积不能以因子开头/结尾，避免回显因子时被误认成求值结果
        if str(product).startswith(str(a)) or str(product).endswith(str(b)):
            continue
        return a, b, product
    return 7919, 104729 % 9000 + 1000, 7919 * (104729 % 9000 + 1000)


def _contains_number(body: str, number: int) -> bool:
    """独立数字出现（前后不能再有数字，避免长 ID 里截出乘积）。"""
    return re.search(rf"(?<!\d){number}(?!\d)", body or "") is not None


def confirm_arith(send, wrap, baseline: str = "", rounds: int = 2):
    """随机大数乘法双轮确认。

    send(payload) -> 响应正文 str 或 None；wrap(a, b) -> payload。
    全部轮次都满足「乘积出现、基线无乘积、payload 未原样回显」
    才返回 [(a, b, product), ...]，否则返回 None。
    """
    proofs = []
    for _ in range(max(1, rounds)):
        a, b, product = random_product()
        payload = wrap(a, b)
        body = send(payload)
        if not body:
            return None
        if payload in body:
            return None                     # 原样回显，不是求值
        if _contains_number(baseline or "", product):
            return None                     # 基线本就有这个数
        if not _contains_number(body, product):
            return None
        proofs.append((a, b, product))
    return proofs
