"""
字典管理工具（弱口令 / 用户名 / 目录 / 子域名 / 凭据对）

用途：把散落在各模块里的内置字典（dirbust 目录表、ssh/mysql 弱口令表等）
统一成可导入、合并、更新、校验、导出的文本字典，并给每份字典留一份
manifest（条数 / sha256 / 来源 / 更新时间），避免「字典换了但没人知道」。

设计约束：
  * 默认纯本地：import/merge/init 只读写本地文件，不联网。
  * update 只有在显式传入 http(s) URL 时才联网拉取，且有大小上限；
    扫描流程本身不会调用它（不给扫描加隐式外联）。
  * 规范化按类型分开：目录条目拒绝绝对 URL / ``..`` 穿越 / 空白；
    口令保留内部空格与大小写，只去首尾空白与控制字符；
    子域名只收合法 label；凭据对必须是 ``user:pass``。
  * 去重保序：字典顺序即优先级（弱口令先试高频的），不做字母排序。

CLI（在仓库根目录）：
    python -m utils.dict_manager init   --dir dicts
    python -m utils.dict_manager import --kind dirs --src my.txt --dest dicts/dirs.txt
    python -m utils.dict_manager update --kind passwords --src ./new.txt --dest dicts/passwords.txt
    python -m utils.dict_manager update --kind dirs --src https://example.com/dirs.txt --dest dicts/dirs.txt
    python -m utils.dict_manager merge  --kind dirs --dest dicts/dirs.txt a.txt b.txt
    python -m utils.dict_manager stats  --kind dirs dicts/dirs.txt
    python -m utils.dict_manager verify dicts/dirs.txt
    python -m utils.dict_manager show   --kind passwords --builtin --limit 20

Author: 火柴 | GitHub: huocai250
"""
import argparse
import hashlib
import json
import os
import re
import sys
import time

KINDS = ("passwords", "users", "dirs", "subdomains", "creds", "generic")

# 单条长度上限：防误导入二进制/整行日志把字典撑爆
MAX_ENTRY_LEN = 256
# update 拉取上限（字节）：字典再大也不该超过这个量级
MAX_UPDATE_BYTES = 20 * 1024 * 1024

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


# --------------------------------------------------------------------
# 规范化 / 校验（纯函数）
# --------------------------------------------------------------------
def normalize_entry(kind, raw):
    """把一行原始文本规范化为字典条目；不合法返回 None。

    kind 见 KINDS。注释行（# 开头）与空行也返回 None，调用方用
    parse_lines 区分统计口径。
    """
    if raw is None:
        return None
    text = str(raw).strip().strip("\ufeff")
    if not text or text.startswith("#"):
        return None
    if len(text) > MAX_ENTRY_LEN or _CONTROL_RE.search(text):
        return None
    kind = (kind or "generic").lower()

    if kind == "dirs":
        # 目录字典是相对路径：绝对 URL、协议相对、穿越段一律拒绝，
        # 否则 dirbust 会拼出作用域外的请求或无意义路径。
        if "://" in text or text.startswith("//") or any(c.isspace() for c in text):
            return None
        text = text.lstrip("/")
        # Windows 反斜杠同样是路径分隔符，校验前先归一化，防 ..\ 穿越漏检
        if not text or ".." in text.replace("\\", "/").split("/"):
            return None
        return text
    if kind == "subdomains":
        text = text.lower().strip(".")
        if not text or any(not _LABEL_RE.match(p) for p in text.split(".")):
            return None
        return text
    if kind == "users":
        if any(c.isspace() for c in text) or ":" in text:
            return None
        return text
    if kind == "creds":
        if ":" not in text:
            return None
        user, _, pwd = text.partition(":")
        user = user.strip()
        if not user or any(c.isspace() for c in user):
            return None
        return f"{user}:{pwd}"
    # passwords / generic：保留内部空格与大小写（口令本身可能带空格）
    return text


def parse_lines(text, kind="generic"):
    """解析整份字典文本，返回 (entries, stats)。

    entries 去重保序；stats 记录 total/kept/duplicate/invalid/comment/blank，
    导入时把「丢了多少、为什么丢」如实报给用户，而不是静默吞掉。
    """
    entries, seen = [], set()
    stats = {"total": 0, "kept": 0, "duplicate": 0,
              "invalid": 0, "comment": 0, "blank": 0}
    for line in (text or "").splitlines():
        stats["total"] += 1
        stripped = line.strip()
        if not stripped:
            stats["blank"] += 1
            continue
        if stripped.startswith("#"):
            stats["comment"] += 1
            continue
        entry = normalize_entry(kind, line)
        if entry is None:
            stats["invalid"] += 1
            continue
        if entry in seen:
            stats["duplicate"] += 1
            continue
        seen.add(entry)
        entries.append(entry)
    stats["kept"] = len(entries)
    return entries, stats


def merge_entries(*lists):
    """多份条目列表合并去重保序（先出现的优先级更高）。"""
    out, seen = [], set()
    for lst in lists:
        for entry in lst or []:
            if entry not in seen:
                seen.add(entry)
                out.append(entry)
    return out


def entries_digest(entries):
    """条目集合的 sha256（按顺序，一行一条，末尾换行）。"""
    blob = "".join(f"{e}\n" for e in entries or [])
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def entry_stats(entries, kind="generic"):
    """一份字典的概览统计（条数/长度分布/摘要）。"""
    entries = list(entries or [])
    lengths = [len(e) for e in entries]
    return {
        "kind": kind,
        "count": len(entries),
        "sha256": entries_digest(entries),
        "min_len": min(lengths) if lengths else 0,
        "max_len": max(lengths) if lengths else 0,
        "avg_len": round(sum(lengths) / len(lengths), 2) if lengths else 0,
    }


# --------------------------------------------------------------------
# 文件读写 / manifest
# --------------------------------------------------------------------
def load_dict(path, kind="generic", limit=None):
    """从本地文件加载字典（去重保序）。文件不存在抛 FileNotFoundError。"""
    with open(path, encoding="utf-8", errors="ignore") as f:
        entries, _ = parse_lines(f.read(), kind)
    if limit is not None and limit > 0:
        entries = entries[:limit]
    return entries


def load_wordlist(path, kind="dirs", builtin=None):
    """dirbust 等模块的加载入口：内置表 + 自定义文件合并（自定义不覆盖顺序）。

    path 为空/不存在时只返回内置表副本；存在时内置在前、自定义补充在后，
    与旧行为（sorted(set(...)) 打乱优先级）相比保留高频条目靠前。
    """
    base = list(builtin or [])
    if path and os.path.exists(path):
        custom = load_dict(path, kind)
        return merge_entries(base, custom)
    return base


def manifest_path(dict_path):
    return f"{dict_path}.manifest.json"


def save_dict(entries, path, kind="generic", source=""):
    """原子写字典文件 + manifest，返回 manifest dict。"""
    entries = merge_entries(entries)
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        for entry in entries:
            f.write(entry + "\n")
    os.replace(tmp, path)
    manifest = {
        "kind": kind,
        "count": len(entries),
        "sha256": entries_digest(entries),
        "source": source,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "tool": "utils.dict_manager",
    }
    with open(manifest_path(path), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
        f.write("\n")
    return manifest


def read_manifest(dict_path):
    """读 manifest；不存在/损坏返回 None。"""
    try:
        with open(manifest_path(dict_path), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def verify_dict(dict_path, kind=None):
    """校验字典文件与 manifest 是否一致，返回 (ok, detail dict)。"""
    manifest = read_manifest(dict_path)
    if manifest is None:
        return False, {"error": "manifest 不存在或损坏",
                       "manifest": manifest_path(dict_path)}
    kind = kind or manifest.get("kind") or "generic"
    try:
        entries = load_dict(dict_path, kind)
    except OSError as e:
        return False, {"error": f"字典文件不可读: {e}"}
    digest = entries_digest(entries)
    ok = digest == manifest.get("sha256") and len(entries) == manifest.get("count")
    return ok, {"kind": kind, "count": len(entries), "sha256": digest,
                "manifest_count": manifest.get("count"),
                "manifest_sha256": manifest.get("sha256"),
                "source": manifest.get("source", "")}


# --------------------------------------------------------------------
# 内置字典汇总（懒导入，避免 utils -> modules 的循环依赖）
# --------------------------------------------------------------------
def builtin_entries(kind):
    """汇总各模块的内置表作为种子字典。

    passwords/users 来自 ssh/mysql/tomcat/nacos 的默认表（空口令在
    文本字典里无法表示，跳过并在 init 时提示）；dirs 来自 dirbust；
    subdomains 来自 subdomain 模块；creds 由 tomcat/nacos 凭据对拼成。
    """
    kind = (kind or "").lower()
    out = []
    if kind == "dirs":
        from modules.dirbust import BUILTIN_WORDLIST
        out = list(BUILTIN_WORDLIST)
    elif kind == "subdomains":
        from modules.subdomain import DEFAULT_SUBS
        out = list(DEFAULT_SUBS)
    elif kind in ("passwords", "users", "creds"):
        from modules import mysql_exploit, nacos_exploit, ssh_exploit, tomcat_exploit
        if kind == "passwords":
            out = (list(ssh_exploit.DEFAULT_PASSWORDS)
                   + list(mysql_exploit.DEFAULT_PASSWORDS)
                   + [p for _, p in tomcat_exploit.CREDS]
                   + [p for _, p in nacos_exploit.DEFAULT_CREDS])
        elif kind == "users":
            out = (list(ssh_exploit.DEFAULT_USERS)
                   + list(mysql_exploit.DEFAULT_USERS)
                   + [u for u, _ in tomcat_exploit.CREDS]
                   + [u for u, _ in nacos_exploit.DEFAULT_CREDS])
        else:
            out = ([f"{u}:{p}" for u, p in tomcat_exploit.CREDS]
                   + [f"{u}:{p}" for u, p in nacos_exploit.DEFAULT_CREDS])
    else:
        raise ValueError(f"未知字典类型: {kind}（可选: {', '.join(KINDS)}）")
    # 规范化 + 去重保序（空口令等无法落盘的条目在此被过滤）
    entries, _ = parse_lines("\n".join(str(e) for e in out), kind)
    return entries


def init_dicts(directory):
    """把内置种子字典落盘到 directory，返回 {kind: manifest}。"""
    os.makedirs(directory, exist_ok=True)
    result = {}
    for kind in ("passwords", "users", "dirs", "subdomains", "creds"):
        entries = builtin_entries(kind)
        result[kind] = save_dict(
            entries, os.path.join(directory, f"{kind}.txt"),
            kind=kind, source="builtin")
    return result


# --------------------------------------------------------------------
# 导入 / 更新
# --------------------------------------------------------------------
def import_dict(src, dest, kind="generic", mode="merge"):
    """把本地字典文件 src 导入 dest（merge=与现有合并，replace=覆盖）。

    返回统计 dict（含 parse 统计、导入前后条数、manifest）。
    """
    if mode not in ("merge", "replace"):
        raise ValueError(f"mode 只能是 merge/replace，实际为 {mode!r}")
    with open(src, encoding="utf-8", errors="ignore") as f:
        incoming, parse_stats = parse_lines(f.read(), kind)
    existing = []
    if mode == "merge" and os.path.exists(dest):
        existing = load_dict(dest, kind)
    merged = merge_entries(existing, incoming)
    manifest = save_dict(merged, dest, kind=kind, source=f"import:{src}")
    return {"kind": kind, "mode": mode, "src": src, "dest": dest,
            "before": len(existing), "incoming": len(incoming),
            "after": len(merged), "added": len(merged) - len(existing),
            "parse": parse_stats, "manifest": manifest}


def _fetch_url(url, opener=None, max_bytes=MAX_UPDATE_BYTES, timeout=30):
    """显式 update 时才走这里：拉取远程字典文本（大小封顶）。"""
    if opener is not None:                      # 测试注入 / 自定义拉取
        data = opener(url)
        if isinstance(data, str):
            return data
        return bytes(data[:max_bytes]).decode("utf-8", "ignore")
    import urllib.request
    req = urllib.request.Request(
        url, headers={"User-Agent": "WebVulnScanner dict_manager"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - 显式用户指定 URL
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"远程字典超过大小上限 {max_bytes} 字节，已拒绝")
    return data.decode("utf-8", "ignore")


def update_dict(dest, source, kind="generic", mode="merge", opener=None):
    """用 source（本地路径或 http(s) URL）更新 dest 字典。

    只有调用方显式给出 URL 时才联网；扫描流程不调用本函数。
    """
    if mode not in ("merge", "replace"):
        raise ValueError(f"mode 只能是 merge/replace，实际为 {mode!r}")
    if isinstance(source, str) and source.lower().startswith(("http://", "https://")):
        text = _fetch_url(source, opener=opener)
        incoming, parse_stats = parse_lines(text, kind)
        existing = load_dict(dest, kind) if mode == "merge" and os.path.exists(dest) else []
        merged = merge_entries(existing, incoming)
        manifest = save_dict(merged, dest, kind=kind, source=f"update:{source}")
        return {"kind": kind, "mode": mode, "src": source, "dest": dest,
                "before": len(existing), "incoming": len(incoming),
                "after": len(merged), "added": len(merged) - len(existing),
                "parse": parse_stats, "manifest": manifest}
    result = import_dict(source, dest, kind=kind, mode=mode)
    result["manifest"]["source"] = f"update:{source}"
    return result


def merge_files(sources, dest, kind="generic"):
    """把多份本地字典合并成一份（保序去重），返回统计。"""
    lists, total_parse = [], {"total": 0, "duplicate": 0, "invalid": 0}
    for src in sources:
        with open(src, encoding="utf-8", errors="ignore") as f:
            entries, stats = parse_lines(f.read(), kind)
        lists.append(entries)
        for key in total_parse:
            total_parse[key] += stats.get(key, 0)
    merged = merge_entries(*lists)
    manifest = save_dict(merged, dest, kind=kind,
                         source="merge:" + ",".join(sources))
    return {"kind": kind, "dest": dest, "sources": list(sources),
            "after": len(merged), "parse": total_parse, "manifest": manifest}


def diff_entries(old, new):
    """两份条目列表的增删差异（更新前预览用）。"""
    old_set, new_set = set(old or []), set(new or [])
    return {"added": [e for e in new or [] if e not in old_set],
            "removed": [e for e in old or [] if e not in new_set],
            "kept": len(old_set & new_set)}


# --------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------
def _print_json(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="dict_manager", description="弱口令/目录等字典的导入、合并、更新与校验")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="把内置种子字典落盘")
    p.add_argument("--dir", default="dicts")

    for name, help_text in (("import", "导入本地字典文件"),
                            ("update", "用本地文件或 URL 更新字典")):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--kind", default="generic", choices=KINDS)
        p.add_argument("--src", required=True)
        p.add_argument("--dest", required=True)
        p.add_argument("--mode", default="merge", choices=("merge", "replace"))

    p = sub.add_parser("merge", help="合并多份字典")
    p.add_argument("--kind", default="generic", choices=KINDS)
    p.add_argument("--dest", required=True)
    p.add_argument("sources", nargs="+")

    p = sub.add_parser("stats", help="查看字典统计")
    p.add_argument("--kind", default="generic", choices=KINDS)
    p.add_argument("path")

    p = sub.add_parser("verify", help="校验字典与 manifest 一致性")
    p.add_argument("path")

    p = sub.add_parser("show", help="打印字典条目（默认内置表）")
    p.add_argument("--kind", default="dirs", choices=KINDS)
    p.add_argument("--builtin", action="store_true")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("path", nargs="?")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "init":
            _print_json(init_dicts(args.dir))
        elif args.cmd == "import":
            _print_json(import_dict(args.src, args.dest, args.kind, args.mode))
        elif args.cmd == "update":
            _print_json(update_dict(args.dest, args.src, args.kind, args.mode))
        elif args.cmd == "merge":
            _print_json(merge_files(args.sources, args.dest, args.kind))
        elif args.cmd == "stats":
            _print_json(entry_stats(load_dict(args.path, args.kind), args.kind))
        elif args.cmd == "verify":
            ok, detail = verify_dict(args.path)
            _print_json({"ok": ok, **detail})
            return 0 if ok else 1
        elif args.cmd == "show":
            if args.builtin or not args.path:
                entries = builtin_entries(args.kind)
            else:
                entries = load_dict(args.path, args.kind)
            for entry in entries[:max(0, args.limit)]:
                print(entry)
            print(f"# 共 {len(entries)} 条", file=sys.stderr)
    except (OSError, ValueError) as e:
        print(f"错误: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
