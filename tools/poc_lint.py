#!/usr/bin/env python3
"""
PoC 模板校验工具（lint）
Author: 火柴 | GitHub: huocai250

提交/新增 PoC 模板前先跑一遍，避免把跑不了、误报、重复 id 的模板
塞进模板库。校验项与 core.poc_engine 的真实执行能力对齐：

  ERROR（退出码 1）
    - YAML 解析失败 / 文档不是 mapping
    - 缺 id，或 id 在库内重复
    - info.severity 不在 critical/high/medium/low/info
    - 没有 http/requests 请求段（引擎无从执行）
    - 请求段既无 path/paths 也无 raw
    - matchers.type 不在引擎支持集合内
    - matchers 正则（regex）编译失败
  WARN（不影响退出码，--strict 时升级为 ERROR）
    - 缺 info.name / info.author / info.tags
    - 模板含引擎不支持的协议（code/javascript/tcp/...，永远不会执行）
    - 只有弱匹配器（status/size 等，误报风险高，见 poc_engine._weak_matchers）
    - 请求方法不在引擎支持集合内
    - id 不符合小写连字符命名习惯

用法：
  python tools/poc_lint.py                 # 校验 pocs/builtin + pocs/nuclei
  python tools/poc_lint.py path/to/tpl.yaml [更多文件/目录...]
  python tools/poc_lint.py --strict --quiet
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

try:
    import yaml
except ImportError:
    print("[!] 需要 PyYAML: pip install PyYAML")
    sys.exit(2)

from core.poc_engine import SUPPORTED_METHODS, UNSUPPORTED_PROTOCOLS, _weak_matchers

SEVERITIES = {"critical", "high", "medium", "low", "info"}
# 与 core.poc_engine.PocRunner._match 实际实现的 matcher 类型保持一致
MATCHER_TYPES = {"word", "regex", "status", "size", "dsl", "header", "binary"}
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


def _docs(path):
    """读一个 YAML 文件，返回 (docs, error)。多文档文件逐个返回。"""
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            return [d for d in yaml.safe_load_all(fh) if d is not None], None
    except Exception as e:                       # noqa: BLE001
        return [], f"YAML 解析失败: {e}"


def lint_template(tpl, seen_ids):
    """校验单个模板 dict，返回 (errors, warnings) 字符串列表。"""
    errors, warnings = [], []
    if not isinstance(tpl, dict):
        return ["模板文档不是 mapping"], warnings

    tid = tpl.get("id")
    if not tid or not isinstance(tid, str):
        errors.append("缺 id（或 id 不是字符串）")
        tid = "<no-id>"
    else:
        if tid in seen_ids:
            errors.append(f"id 重复: {tid}（已在 {seen_ids[tid]} 出现）")
        if not _ID_RE.match(tid):
            warnings.append(f"id 命名不规范（建议小写字母/数字/连字符）: {tid}")

    info = tpl.get("info") or {}
    if not isinstance(info, dict):
        errors.append("info 不是 mapping")
        info = {}
    sev = str(info.get("severity", "")).lower()
    if sev not in SEVERITIES:
        errors.append(f"info.severity 非法: {info.get('severity')!r}"
                      f"（应为 {'/'.join(sorted(SEVERITIES))}）")
    for field in ("name", "author", "tags"):
        if not info.get(field):
            warnings.append(f"缺 info.{field}")

    for proto in UNSUPPORTED_PROTOCOLS:
        if tpl.get(proto):
            warnings.append(f"含引擎不支持的协议段 {proto}:，该模板永远不会执行")

    reqs = tpl.get("http") or tpl.get("requests")
    if not isinstance(reqs, list) or not reqs:
        errors.append("没有 http/requests 请求段，引擎无从执行")
        return errors, warnings
    for i, req in enumerate(reqs):
        where = f"http[{i}]"
        if not isinstance(req, dict):
            errors.append(f"{where} 不是 mapping")
            continue
        if not (req.get("path") or req.get("paths") or req.get("raw")):
            errors.append(f"{where} 既无 path/paths 也无 raw")
        methods = req.get("method")
        if methods is not None:
            seq = methods if isinstance(methods, (list, tuple)) else [methods]
            for m in seq:
                if str(m).upper() not in SUPPORTED_METHODS:
                    warnings.append(f"{where} 方法 {m} 不在引擎支持集合内")
        matchers = req.get("matchers") or []
        if matchers and _weak_matchers(matchers):
            warnings.append(f"{where} 只有弱匹配器（status/size 等），误报风险高")
        for j, m in enumerate(matchers):
            if not isinstance(m, dict):
                errors.append(f"{where}.matchers[{j}] 不是 mapping")
                continue
            mtype = str(m.get("type", "status")).lower()
            if mtype not in MATCHER_TYPES:
                errors.append(f"{where}.matchers[{j}] type 非法: {mtype}"
                              f"（支持 {'/'.join(sorted(MATCHER_TYPES))}）")
            if mtype == "regex":
                for pat in m.get("regex") or []:
                    try:
                        re.compile(str(pat))
                    except re.error as e:
                        errors.append(f"{where}.matchers[{j}] 正则编译失败: {pat!r} ({e})")
            if mtype == "binary":
                for h in m.get("binary") or []:
                    try:
                        if not bytes.fromhex(str(h).replace(" ", "")):
                            raise ValueError("空 hex")
                    except ValueError as e:
                        errors.append(f"{where}.matchers[{j}] binary hex 非法: {h!r} ({e})")
    return errors, warnings


def collect_files(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            for base, _, names in os.walk(p):
                files += [os.path.join(base, n) for n in sorted(names)
                          if n.endswith((".yaml", ".yml"))]
        elif os.path.isfile(p):
            files.append(p)
        else:
            print(f"[!] 路径不存在: {p}")
    return files


def lint_paths(paths, strict=False, quiet=False):
    """校验给定文件/目录，返回 (error_count, warning_count, template_count)。"""
    files = collect_files(paths)
    seen_ids = {}
    n_err = n_warn = n_tpl = 0
    for path in files:
        docs, err = _docs(path)
        rel = os.path.relpath(path, ROOT)
        if err:
            n_err += 1
            print(f"ERROR {rel}: {err}")
            continue
        for tpl in docs:
            n_tpl += 1
            errors, warnings = lint_template(tpl, seen_ids)
            tid = tpl.get("id") if isinstance(tpl, dict) else None
            if tid and tid not in seen_ids:
                seen_ids[tid] = rel
            for e in errors:
                n_err += 1
                print(f"ERROR {rel} [{tid or '?'}]: {e}")
            for w in warnings:
                n_warn += 1
                if strict:
                    n_err += 1
                    print(f"ERROR(strict) {rel} [{tid or '?'}]: {w}")
                elif not quiet:
                    print(f"WARN  {rel} [{tid or '?'}]: {w}")
    print(f"poc_lint: {n_tpl} 个模板 / {len(files)} 个文件，"
          f"{n_err} error，{n_warn} warning")
    return n_err, n_warn, n_tpl


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    strict = "--strict" in argv
    quiet = "--quiet" in argv
    paths = [a for a in argv if not a.startswith("--")]
    if not paths:
        paths = [os.path.join(ROOT, "pocs", "builtin"),
                 os.path.join(ROOT, "pocs", "nuclei")]
    n_err, _, _ = lint_paths(paths, strict=strict, quiet=quiet)
    return 1 if n_err else 0


if __name__ == "__main__":
    sys.exit(main())
