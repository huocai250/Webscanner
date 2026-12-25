"""
插件市场（E20）：社区模块的索引 / 安装 / 更新 / 卸载。

设计边界（与 core/plugins.py 的热加载配套）：
  - 索引是 JSON：本地文件或 http(s) URL 均可，格式见 plugins/index.example.json
        {"plugins": [{"name", "version", "description", "author", "tags",
                      "url" | "file", "sha256", "size"?, "homepage"?}]}
    也接受顶层直接是列表。`file` 是相对索引文件所在目录的本地路径
    （离线/本地靶场用），`url` 是 http(s) 下载地址。
  - 安装校验（缺一不可，任一失败都不落盘）：
      1) name 必须是 ^[a-z][a-z0-9_-]{1,63}$，落盘文件名由 name 派生，
         索引里写什么路径都不能穿越到 plugins 目录之外；
      2) 必须带 sha256 且与下载内容一致（无校验和 = 拒绝安装）；
      3) 体积上限 MAX_PLUGIN_BYTES；
      4) 静态校验：能被 ast 解析、定义了继承 BaseScanner 的类且带 name
         属性、且不含明显危险构造（eval/exec/compile/__import__、
         subprocess、os.system/popen、socket 直连等）。这只是安装期
         筛查，不是沙箱——插件最终仍是本地代码，只装你信任的来源。
  - 安装只是把 .py 放进 plugins 目录并在 .market.json 记账，
    不会自动执行；真正加载仍走 --plugins 的显式开关。
  - 更新：只允许装更高版本（force=True 可覆盖同版本重装）；
    覆盖前把旧文件备份为 <name>.py.bak，校验失败时旧版原样保留。
  - 卸载：只删市场装过的文件（.market.json 里有记录的），
    用户自己手放的插件不会被误删。

命令行（不经 main.py）：
    python -m core.plugin_market list   --index plugins/index.example.json
    python -m core.plugin_market install <name> --index <索引> [--dir plugins]
    python -m core.plugin_market update  --index <索引> [--dir plugins]
    python -m core.plugin_market installed [--dir plugins]
    python -m core.plugin_market uninstall <name> [--dir plugins]

Author: 火柴 | GitHub: huocai250
"""
import ast
import hashlib
import json
import os
import re
import time
from urllib.parse import urlparse

MAX_PLUGIN_BYTES = 2 * 1024 * 1024      # 单插件体积上限
MAX_INDEX_BYTES = 4 * 1024 * 1024       # 索引体积上限
MANIFEST_NAME = ".market.json"
_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class MarketError(Exception):
    """市场操作失败（索引非法 / 校验不过 / 版本不允许等）。"""


# ---------------------------------------------------------------- 版本
def parse_version(v) -> tuple:
    """'1.2.3-beta' -> (1, 2, 3)；无法解析的部分按 0 计。"""
    parts = []
    for seg in re.split(r"[.\-+_]", str(v or "0")):
        if seg.isdigit():
            parts.append(int(seg))
        elif seg:
            break
    return tuple(parts) or (0,)


def version_gt(a, b) -> bool:
    pa, pb = parse_version(a), parse_version(b)
    n = max(len(pa), len(pb))
    return pa + (0,) * (n - len(pa)) > pb + (0,) * (n - len(pb))


# ---------------------------------------------------------------- 索引
def _fetch_bytes(source: str, fetcher=None, max_bytes=MAX_INDEX_BYTES) -> bytes:
    """取索引/插件字节：fetcher(source)->bytes 可注入（测试 mock 用）；
    否则 http(s) 走 requests（限时限量），其余按本地文件读。"""
    if fetcher is not None:
        data = fetcher(source)
        if isinstance(data, str):
            data = data.encode("utf-8")
        if len(data) > max_bytes:
            raise MarketError(f"内容超过体积上限 {max_bytes} 字节: {source}")
        return data
    if urlparse(source).scheme in ("http", "https"):
        import requests
        with requests.get(source, timeout=15, stream=True) as r:
            r.raise_for_status()
            chunks, total = [], 0
            for chunk in r.iter_content(65536):
                total += len(chunk)
                if total > max_bytes:
                    raise MarketError(f"内容超过体积上限 {max_bytes} 字节: {source}")
                chunks.append(chunk)
            return b"".join(chunks)
    path = source[7:] if source.startswith("file://") else source
    if os.path.getsize(path) > max_bytes:
        raise MarketError(f"内容超过体积上限 {max_bytes} 字节: {source}")
    with open(path, "rb") as f:
        return f.read()


def validate_entry(entry) -> list:
    """校验一条索引条目，返回问题列表（空 = 合法）。"""
    problems = []
    if not isinstance(entry, dict):
        return ["条目不是对象"]
    name = entry.get("name") or ""
    if not _NAME_RE.match(str(name)):
        problems.append(f"name 非法（需 ^[a-z][a-z0-9_-]{{1,63}}$）: {name!r}")
    if not entry.get("version"):
        problems.append("缺 version")
    if not (entry.get("url") or entry.get("file")):
        problems.append("缺 url / file（至少给一个下载来源）")
    url = entry.get("url") or ""
    if url and urlparse(str(url)).scheme not in ("http", "https"):
        problems.append(f"url 只允许 http/https: {url!r}")
    sha = entry.get("sha256") or ""
    if not _SHA256_RE.match(str(sha)):
        problems.append("缺 sha256 或格式非法（安装强制校验，无校验和不装）")
    return problems


def load_index(source: str, fetcher=None) -> list:
    """加载索引（本地路径 / file:// / http(s) URL），返回合法条目列表。

    非法条目直接报错而不是静默跳过——索引写错了要让维护者看见。
    本地索引的相对 `file` 在安装时按索引所在目录解析（记在 _base 里）。
    """
    raw = _fetch_bytes(source, fetcher=fetcher)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise MarketError(f"索引不是合法 JSON: {source}（{e}）")
    entries = data.get("plugins") if isinstance(data, dict) else data
    if not isinstance(entries, list):
        raise MarketError("索引格式应为 {\"plugins\": [...]} 或 [...]")
    base = ""
    if urlparse(source).scheme not in ("http", "https"):
        path = source[7:] if source.startswith("file://") else source
        base = os.path.dirname(os.path.abspath(path))
    seen, out = set(), []
    for i, entry in enumerate(entries):
        problems = validate_entry(entry)
        if problems:
            raise MarketError(f"索引第 {i} 条非法: {'; '.join(problems)}")
        if entry["name"] in seen:
            raise MarketError(f"索引里 name 重复: {entry['name']}")
        seen.add(entry["name"])
        e = dict(entry)
        e["_base"] = base
        out.append(e)
    return out


# ---------------------------------------------------------------- 静态校验
_BANNED_CALLS = {"eval", "exec", "compile", "__import__", "input"}
_BANNED_ATTRS = {("os", "system"), ("os", "popen"), ("os", "execv"),
                 ("os", "execve"), ("os", "spawnl"), ("os", "spawnv"),
                 ("shutil", "rmtree"), ("subprocess", "run"),
                 ("subprocess", "Popen"), ("subprocess", "call"),
                 ("subprocess", "check_output"), ("socket", "socket")}
_BANNED_IMPORTS = {"subprocess", "ctypes", "pty"}


def validate_plugin_source(source: bytes) -> list:
    """静态校验插件源码，返回问题列表（空 = 通过）。不执行任何代码。"""
    try:
        text = source.decode("utf-8")
    except UnicodeDecodeError:
        return ["插件源码不是 UTF-8 文本"]
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        return [f"插件源码语法错误: {e}"]
    problems = []
    has_scanner = False
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            bases = {getattr(b, "id", None) or getattr(b, "attr", None)
                     for b in node.bases}
            if "BaseScanner" in bases:
                has_scanner = True
                names = {t.id for stmt in node.body
                         if isinstance(stmt, ast.Assign)
                         for t in stmt.targets if isinstance(t, ast.Name)}
                if "name" not in names:
                    problems.append(f"插件类 {node.name} 缺 name 类属性")
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            mods = ([a.name for a in node.names]
                    if isinstance(node, ast.Import) else [node.module or ""])
            for m in mods:
                if m.split(".")[0] in _BANNED_IMPORTS:
                    problems.append(f"禁止导入 {m}（市场插件静态校验）")
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id in _BANNED_CALLS:
                problems.append(f"禁止调用 {fn.id}()（市场插件静态校验）")
            elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                if (fn.value.id, fn.attr) in _BANNED_ATTRS:
                    problems.append(
                        f"禁止调用 {fn.value.id}.{fn.attr}()（市场插件静态校验）")
    if not has_scanner:
        problems.append("未定义继承 BaseScanner 的插件类")
    return problems


# ---------------------------------------------------------------- 已安装记账
def _manifest_path(plugins_dir):
    return os.path.join(plugins_dir, MANIFEST_NAME)


def list_installed(plugins_dir: str) -> dict:
    """读 .market.json：{name: {version, sha256, file, source, installed_at}}"""
    path = _manifest_path(plugins_dir)
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_manifest(plugins_dir, manifest):
    os.makedirs(plugins_dir, exist_ok=True)
    tmp = _manifest_path(plugins_dir) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2, sort_keys=True)
    os.replace(tmp, _manifest_path(plugins_dir))


def verify_installed(plugins_dir: str) -> list:
    """复核已装插件文件与记账 sha256 是否一致，返回异常列表。"""
    bad = []
    for name, rec in list_installed(plugins_dir).items():
        path = os.path.join(plugins_dir, rec.get("file") or f"{name}.py")
        if not os.path.isfile(path):
            bad.append({"name": name, "problem": "文件丢失"})
            continue
        with open(path, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        if digest.lower() != str(rec.get("sha256", "")).lower():
            bad.append({"name": name, "problem": "sha256 与安装记录不一致（被改动过）"})
    return bad


def check_updates(entries: list, plugins_dir: str) -> list:
    """对照索引与已装记录，列出每个插件的版本状态。"""
    installed = list_installed(plugins_dir)
    out = []
    for e in entries:
        cur = installed.get(e["name"], {}).get("version")
        out.append({
            "name": e["name"], "latest": e["version"], "installed": cur,
            "update_available": bool(cur and version_gt(e["version"], cur)),
            "description": e.get("description", ""), "author": e.get("author", ""),
            "tags": e.get("tags", []),
        })
    return out


# ---------------------------------------------------------------- 安装/更新/卸载
def _entry_source(entry) -> str:
    if entry.get("url"):
        return str(entry["url"])
    f = str(entry.get("file") or "")
    if os.path.isabs(f) or urlparse(f).scheme in ("http", "https", "file"):
        return f
    base = entry.get("_base") or ""
    return os.path.join(base, f) if base else f


def install(entry: dict, plugins_dir: str, fetcher=None, force=False) -> dict:
    """安装（或升级）一个插件条目，返回安装记录。校验失败抛 MarketError，
    且不落盘、不动旧版。"""
    problems = validate_entry(entry)
    if problems:
        raise MarketError(f"条目非法: {'; '.join(problems)}")
    name = entry["name"]
    installed = list_installed(plugins_dir)
    cur = installed.get(name, {}).get("version")
    if cur and not force and not version_gt(entry["version"], cur):
        raise MarketError(
            f"{name} 已装 {cur}，索引版本 {entry['version']} 不更高"
            "（同版重装/降级需 force=True）")
    source = _entry_source(entry)
    data = _fetch_bytes(source, fetcher=fetcher, max_bytes=MAX_PLUGIN_BYTES)
    digest = hashlib.sha256(data).hexdigest()
    if digest.lower() != str(entry["sha256"]).lower():
        raise MarketError(
            f"{name} sha256 校验失败：索引 {entry['sha256']} != 实际 {digest}，拒绝安装")
    problems = validate_plugin_source(data)
    if problems:
        raise MarketError(f"{name} 静态校验未通过: {'; '.join(problems)}")

    os.makedirs(plugins_dir, exist_ok=True)
    dest = os.path.join(plugins_dir, f"{name}.py")   # 文件名只由 name 派生
    if os.path.isfile(dest):
        with open(dest, "rb") as f:
            old = f.read()
        with open(dest + ".bak", "wb") as f:
            f.write(old)
    tmp = dest + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, dest)
    record = {"version": entry["version"], "sha256": digest,
              "file": f"{name}.py", "source": source,
              "installed_at": int(time.time())}
    installed[name] = record
    _save_manifest(plugins_dir, installed)
    return {"name": name, **record, "upgraded_from": cur}


def install_by_name(name: str, entries: list, plugins_dir: str,
                    fetcher=None, force=False) -> dict:
    for e in entries:
        if e["name"] == name:
            return install(e, plugins_dir, fetcher=fetcher, force=force)
    raise MarketError(f"索引里没有插件: {name}")


def update_all(entries: list, plugins_dir: str, fetcher=None) -> list:
    """把所有已装且索引里有更高版本的插件升级，返回逐个结果。"""
    results = []
    for row in check_updates(entries, plugins_dir):
        if row["update_available"]:
            try:
                rec = install_by_name(row["name"], entries, plugins_dir,
                                      fetcher=fetcher)
                results.append({"name": row["name"], "ok": True,
                                "from": row["installed"], "to": rec["version"]})
            except MarketError as e:
                results.append({"name": row["name"], "ok": False, "error": str(e)})
    return results


def uninstall(name: str, plugins_dir: str) -> bool:
    """卸载市场装的插件。不是市场装的（无记账）返回 False 且不删文件。"""
    installed = list_installed(plugins_dir)
    rec = installed.pop(name, None)
    if rec is None:
        return False
    for suffix in ("", ".bak"):
        try:
            os.remove(os.path.join(plugins_dir,
                                   (rec.get("file") or f"{name}.py") + suffix))
        except OSError:
            pass
    _save_manifest(plugins_dir, installed)
    return True


# ---------------------------------------------------------------- CLI
def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="plugin_market", description="插件市场")
    ap.add_argument("cmd", choices=["list", "install", "update",
                                    "installed", "uninstall", "verify"])
    ap.add_argument("name", nargs="?", default="")
    ap.add_argument("--index", default="plugins/index.example.json")
    ap.add_argument("--dir", default="plugins")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "installed":
            for name, rec in sorted(list_installed(args.dir).items()):
                print(f"{name} {rec.get('version')}  ({rec.get('source')})")
            return 0
        if args.cmd == "verify":
            bad = verify_installed(args.dir)
            print("全部一致" if not bad else json.dumps(bad, ensure_ascii=False))
            return 0 if not bad else 1
        if args.cmd == "uninstall":
            ok = uninstall(args.name, args.dir)
            print(f"{'已卸载' if ok else '不是市场安装的插件，未动'}: {args.name}")
            return 0 if ok else 1
        entries = load_index(args.index)
        if args.cmd == "list":
            for row in check_updates(entries, args.dir):
                state = (f"已装 {row['installed']}"
                         + ("，可更新" if row["update_available"] else "")
                         if row["installed"] else "未安装")
                print(f"{row['name']} {row['latest']}  [{state}]  "
                      f"{row['description']}")
        elif args.cmd == "install":
            rec = install_by_name(args.name, entries, args.dir, force=args.force)
            print(f"已安装 {rec['name']} {rec['version']} -> "
                  f"{os.path.join(args.dir, rec['file'])}"
                  "（加载仍需 --plugins 显式开启）")
        elif args.cmd == "update":
            results = update_all(entries, args.dir)
            if not results:
                print("没有可更新的插件")
            for r in results:
                print(r)
            return 0 if all(r["ok"] for r in results) else 1
        return 0
    except MarketError as e:
        print(f"错误: {e}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
