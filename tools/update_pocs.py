#!/usr/bin/env python3
"""
PoC 模板增量更新工具
Author: 火柴 | GitHub: huocai250

把上游 nuclei-templates 的新/改模板增量同步到 pocs/nuclei/，
然后重建 pocs/index.json 并跑一遍 poc_lint 校验。

同步策略（与现有模板库的收录口径一致）：
  - 只同步含 http:/requests: 段的 YAML（本引擎只执行 HTTP 模板）
  - 跳过 default-logins/、token-spray/ 等口令爆破类目录
  - 按相对路径比对内容哈希：只复制新增/变更文件，删除上游已删文件
  - --dry-run 只报告差异，不写盘

本地补丁保留机制：
  本地对上游模板的修正（severity 定级、正则改写、xpath 转 regex 等）
  记录在 pocs/local-patches.json：每条含上游基线文本/哈希、本地版哈希
  和 unified diff（diff 供人工审阅，合并用基线文本做三方合并）。同步时：
    - 上游未变           -> 保留本地版，不覆盖
    - 上游变了           -> 把补丁重放到新上游版上（三方合并），
                            成功则写入合并结果并更新清单基线
    - 补丁重放失败（上游改了同一处）-> 冲突：保留本地版不动，汇报，
                            人工处理后重新 --record-patches
    - 本地版与清单记录不一致（记录后又改过）-> 冲突：保留不动，汇报
    - 本地删除/本地新增的模板同样记录，同步不会把它们加回/删掉
    - 补丁已被上游吸收（上游版 == 本地版）-> 自动注销该条记录
  --force-upstream 可显式放弃全部本地补丁，完全以上游为准。

用法：
  python main.py --update-pocs                 # git 拉取上游后同步（需联网）
  python tools/update_pocs.py --from /path/to/nuclei-templates   # 用本地检出同步
  python tools/update_pocs.py --from DIR --dry-run
  python tools/update_pocs.py --from DIR --record-patches
      # 以 DIR 为上游基线，把当前 pocs/nuclei/ 与基线的差异
      # 全部记录为本地补丁（改完模板后跑一次）
"""
import argparse
import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

UPSTREAM_URL = "https://github.com/projectdiscovery/nuclei-templates.git"
CACHE_DIR = os.path.join(ROOT, ".cache", "nuclei-templates")
DEST_DIR = os.path.join(ROOT, "pocs", "nuclei")
MANIFEST_PATH = os.path.join(ROOT, "pocs", "local-patches.json")
# 与现有收录口径一致：口令爆破/喷洒类不收
SKIP_DIRS = {"default-logins", "token-spray", "credential-stuffing", ".github", ".git"}

# 删除保护：源为空（拉取失败/指错目录的典型症状）一律拒绝；
# 单次同步拟删除数超过 max(下限, 现有数 * 比例) 也拒绝——
# 上游正常删模板是零星几条，成片消失多半是源残缺。
# 确属上游大批下线时，用 --allow-mass-delete 显式放行（源为空仍拒绝）。
MAX_DELETE_RATIO = 0.10
MAX_DELETE_FLOOR = 20


class SyncRefused(ValueError):
    """删除保护触发：拒绝本次同步（未写任何文件）。"""


def _hash_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _hash(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_text(path):
    with open(path, "rb") as fh:
        return fh.read().decode("utf-8", errors="surrogateescape")


def _write_text(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(text.encode("utf-8", errors="surrogateescape"))


def _is_http_template(path):
    """粗筛：文件里含 http:/requests: 顶层段才收（精确校验交给 poc_lint）。"""
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if line.startswith(("http:", "requests:")):
                    return True
    except OSError:
        return False
    return False


def collect_source(src_dir):
    """返回 {相对路径: 绝对路径}，只含应收录的模板。"""
    out = {}
    for base, dirs, names in os.walk(src_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            if not name.endswith((".yaml", ".yml")):
                continue
            path = os.path.join(base, name)
            if _is_http_template(path):
                out[os.path.relpath(path, src_dir)] = path
    return out


def _collect_existing(dest_dir):
    existing = {}
    if os.path.isdir(dest_dir):
        for base, _, names in os.walk(dest_dir):
            for name in names:
                if name.endswith((".yaml", ".yml")):
                    path = os.path.join(base, name)
                    existing[os.path.relpath(path, dest_dir)] = path
    return existing


# ---------- 本地补丁清单 ----------

def load_manifest(manifest_path=MANIFEST_PATH):
    if manifest_path and os.path.isfile(manifest_path):
        with open(manifest_path, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("patches"), dict):
            return data
    return {"version": 1, "patches": {}}


def save_manifest(manifest, manifest_path=MANIFEST_PATH):
    os.makedirs(os.path.dirname(manifest_path), exist_ok=True)
    tmp = manifest_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, manifest_path)


def make_patch(base_text, patched_text, rel):
    """生成 unified diff（base -> patched）。"""
    diff = difflib.unified_diff(
        base_text.splitlines(keepends=True),
        patched_text.splitlines(keepends=True),
        fromfile=f"a/{rel}", tofile=f"b/{rel}", n=3)
    return "".join(diff)


_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def apply_patch(text, patch):
    """把 unified diff 重放到 text 上。

    成功返回合并后文本；任一 hunk 的上下文/删除行对不上返回 None
    （视为与上游新改动冲突，调用方保留本地版并汇报）。
    hunk 位置允许整体偏移（上游在别处增删行时自动找对齐点）。
    """
    lines = text.splitlines(keepends=True)
    hunks = []
    current = None
    for raw in patch.splitlines(keepends=True):
        m = _HUNK_RE.match(raw)
        if m:
            current = {"start": int(m.group(1)), "old": [], "new": []}
            hunks.append(current)
        elif current is not None and raw[:1] in (" ", "-", "+"):
            if raw[0] in (" ", "-"):
                current["old"].append(raw[1:])
            if raw[0] in (" ", "+"):
                current["new"].append(raw[1:])
        # 文件头 ---/+++ 与 "\ No newline" 标记忽略：
        # 模板均为带尾换行的文本，splitlines(keepends) 已保留原样
    if not hunks:
        return None
    offset = 0
    for hunk in hunks:
        old, new = hunk["old"], hunk["new"]
        expect = hunk["start"] - 1 + offset
        pos = None
        # 先试期望位置，再全文件找唯一对齐点
        candidates = [expect] + [i for i in range(len(lines) - len(old) + 1)
                                 if i != expect]
        for cand in candidates:
            if 0 <= cand <= len(lines) - len(old) \
                    and lines[cand:cand + len(old)] == old:
                if pos is not None:
                    return None  # 多处都能对齐，含糊，交人工
                pos = cand
                if cand == expect:
                    break
        if pos is None:
            return None
        lines[pos:pos + len(old)] = new
        offset += len(new) - len(old)
    return "".join(lines)


def _edits(base_lines, other_lines):
    """base -> other 的编辑列表 [(base_start, base_end, replacement_lines)]。"""
    sm = difflib.SequenceMatcher(None, base_lines, other_lines,
                                 autojunk=False)
    return [(i1, i2, other_lines[j1:j2])
            for tag, i1, i2, j1, j2 in sm.get_opcodes() if tag != "equal"]


def three_way_merge(base_text, local_text, upstream_text):
    """行级三方合并：本地与上游改了不同行则合并，改同一处返回 None。

    比重放 unified diff 更稳：上游改了补丁相邻行（如 severity 旁的
    description）不会因上下文对不上而误报冲突。
    """
    base = base_text.splitlines(keepends=True)
    local_edits = _edits(base, local_text.splitlines(keepends=True))
    upstream_edits = _edits(base, upstream_text.splitlines(keepends=True))
    merged_edits = list(local_edits)
    for u_start, u_end, u_repl in upstream_edits:
        duplicate = False
        for l_start, l_end, l_repl in local_edits:
            if (u_start, u_end, u_repl) == (l_start, l_end, l_repl):
                duplicate = True
                break
            # 区间重叠，或一方插入点落在另一方替换区间内部 -> 冲突
            overlap = u_start < l_end and l_start < u_end
            u_insert_inside = u_start == u_end and l_start < u_start < l_end
            l_insert_inside = l_start == l_end and u_start < l_start < u_end
            same_insert = (u_start == u_end == l_start == l_end
                           and u_repl != l_repl)
            if overlap or u_insert_inside or l_insert_inside or same_insert:
                return None
        if not duplicate:
            merged_edits.append((u_start, u_end, u_repl))
    out, pos = [], 0
    for start, end, repl in sorted(merged_edits):
        out.extend(base[pos:start])
        out.extend(repl)
        pos = end
    out.extend(base[pos:])
    return "".join(out)


def _check_delete_guard(source, existing, patches, force_upstream=False,
                        allow_mass_delete=False):
    """写盘前预检删除规模，触发保护抛 SyncRefused（此时尚未动任何文件）。

    拟删除 = 现有但源里没有、且不会被本地补丁保留下来的文件。
    """
    if not source:
        raise SyncRefused(
            "源目录里没有任何可收录模板（为空或指错目录/拉取失败），"
            "拒绝同步以免把本地模板库删空")
    planned = []
    for rel in existing:
        if rel in source:
            continue
        entry = None if force_upstream else patches.get(rel)
        if entry and entry.get("type") in ("added", "modified"):
            continue                      # 本地补丁保留，不算删除
        planned.append(rel)
    limit = max(MAX_DELETE_FLOOR, int(len(existing) * MAX_DELETE_RATIO))
    if len(planned) > limit and not allow_mass_delete:
        raise SyncRefused(
            f"拟删除 {len(planned)} 个模板，超过保护阈值 {limit} 个"
            f"（现有 {len(existing)} 个的 {MAX_DELETE_RATIO:.0%}、下限 "
            f"{MAX_DELETE_FLOOR}），疑似源残缺，拒绝同步；"
            "确认上游确已大批下线时加 --allow-mass-delete")
    return planned


def record_patches(src_dir, dest_dir=DEST_DIR,
                   manifest_path=MANIFEST_PATH, dry_run=False):
    """以 src_dir 为上游基线，把 dest 与基线的差异记录为本地补丁。

    返回 patches dict。注意：dest 中缺失的上游模板记为本地删除，
    dest 独有的记为本地新增——所以基线必须是与 dest 对应的上游版本，
    不要拿残缺目录当基线。
    """
    source = collect_source(src_dir)
    existing = _collect_existing(dest_dir)
    if not source:
        # 拿空目录当基线会把全部本地模板记成「本地新增」/误判差异
        raise SyncRefused(
            "源目录里没有任何可收录模板（为空或指错目录），"
            "拒绝记录本地补丁")
    patches = {}
    for rel in sorted(set(source) | set(existing)):
        if rel in source and rel in existing:
            if _hash(source[rel]) == _hash(existing[rel]):
                continue
            base_text = _read_text(source[rel])
            patched_text = _read_text(existing[rel])
            patches[rel] = {
                "type": "modified",
                "base_sha256": _hash_bytes(
                    base_text.encode("utf-8", errors="surrogateescape")),
                "patched_sha256": _hash(existing[rel]),
                "base": base_text,
                "patch": make_patch(base_text, patched_text, rel),
            }
        elif rel in source:
            patches[rel] = {"type": "deleted",
                            "base_sha256": _hash(source[rel])}
        else:
            patches[rel] = {"type": "added",
                            "patched_sha256": _hash(existing[rel])}
    if not dry_run:
        save_manifest({"version": 1, "patches": patches}, manifest_path)
    return patches


# ---------- 同步 ----------

def sync(src_dir, dest_dir=DEST_DIR, dry_run=False,
         manifest_path=MANIFEST_PATH, force_upstream=False,
         allow_mass_delete=False):
    """增量同步，保留本地补丁。

    返回 (added, updated, removed, preserved, conflicts)：
      added/updated/removed: 相对路径列表（与旧版一致）
      preserved: [(rel, 说明)] 本地补丁被保留/重放的条目
      conflicts: [(rel, 说明)] 需人工处理的条目（本地版未被动过）
    """
    source = collect_source(src_dir)
    existing = _collect_existing(dest_dir)
    manifest = load_manifest(manifest_path)
    patches = manifest["patches"]
    # 删除保护预检：必须在任何写盘之前，触发即整单拒绝
    _check_delete_guard(source, existing, patches,
                        force_upstream=force_upstream,
                        allow_mass_delete=allow_mass_delete)
    manifest_dirty = False

    added, updated, removed, preserved, conflicts = [], [], [], [], []

    for rel, path in sorted(source.items()):
        dest = os.path.join(dest_dir, rel)
        entry = None if force_upstream else patches.get(rel)
        upstream_hash = _hash(path)

        if entry and entry.get("type") == "deleted":
            if rel in existing:
                conflicts.append((rel, "清单记为本地删除，但文件又存在，保留本地文件"))
            elif upstream_hash != entry.get("base_sha256"):
                conflicts.append((rel, "本地已删除，但上游更新了此模板，仍保持删除"))
            else:
                preserved.append((rel, "本地删除保留"))
            continue

        if entry and entry.get("type") == "added":
            # 本地新增的路径上游也有了
            if rel in existing and _hash(existing[rel]) == upstream_hash:
                preserved.append((rel, "上游已收录相同文件，注销本地新增记录"))
                if not dry_run:
                    del patches[rel]
                    manifest_dirty = True
            else:
                conflicts.append((rel, "本地新增与上游同名文件内容不同，保留本地版"))
            continue

        if entry and entry.get("type") == "modified":
            if rel not in existing:
                conflicts.append((rel, "清单记为本地修正，但本地文件缺失，未自动恢复"))
                continue
            local_hash = _hash(existing[rel])
            if upstream_hash == entry.get("patched_sha256"):
                preserved.append((rel, "补丁已被上游吸收，注销记录"))
                if local_hash != upstream_hash and not dry_run:
                    shutil.copyfile(path, dest)
                if not dry_run:
                    del patches[rel]
                    manifest_dirty = True
                continue
            if local_hash != entry.get("patched_sha256"):
                conflicts.append(
                    (rel, "本地版与清单记录不一致（记录后又改过），"
                          "保留不动；确认后重跑 --record-patches"))
                continue
            if upstream_hash == entry.get("base_sha256"):
                preserved.append((rel, "上游未变，保留本地修正"))
                continue
            # 上游变了：重放补丁做三方合并
            upstream_text = _read_text(path)
            if "base" in entry:
                merged = three_way_merge(entry["base"],
                                         _read_text(existing[rel]),
                                         upstream_text)
            else:
                merged = apply_patch(upstream_text, entry.get("patch", ""))
            if merged is None:
                conflicts.append(
                    (rel, "上游改动与本地补丁冲突（同一处），保留本地版，"
                          "请人工合并后重跑 --record-patches"))
                continue
            if merged == upstream_text:
                preserved.append((rel, "补丁内容已在上游，注销记录"))
                if not dry_run:
                    shutil.copyfile(path, dest)
                    del patches[rel]
                    manifest_dirty = True
                updated.append(rel)
                continue
            preserved.append((rel, "上游已更新，本地补丁已自动重放合并"))
            updated.append(rel)
            if not dry_run:
                _write_text(dest, merged)
                entry["base_sha256"] = upstream_hash
                entry["patched_sha256"] = _hash_bytes(
                    merged.encode("utf-8", errors="surrogateescape"))
                entry["base"] = upstream_text
                entry["patch"] = make_patch(upstream_text, merged, rel)
                manifest_dirty = True
            continue

        # 无本地补丁：常规增量
        if rel not in existing:
            added.append(rel)
        elif upstream_hash != _hash(existing[rel]):
            updated.append(rel)
        else:
            continue
        if not dry_run:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copyfile(path, dest)

    for rel, path in sorted(existing.items()):
        if rel in source:
            continue
        entry = None if force_upstream else patches.get(rel)
        if entry and entry.get("type") == "added":
            preserved.append((rel, "本地新增模板保留"))
            continue
        if entry and entry.get("type") == "modified":
            conflicts.append((rel, "上游已删除此模板，但本地有修正，保留本地版"))
            continue
        removed.append(rel)
        if not dry_run:
            os.remove(path)
            if entry:  # deleted 记录且上游也删了，注销
                del patches[rel]
                manifest_dirty = True

    if manifest_dirty and not dry_run:
        save_manifest(manifest, manifest_path)
    return added, updated, removed, preserved, conflicts


def fetch_upstream():
    """git clone/pull 上游到 .cache/，返回检出目录。"""
    if os.path.isdir(os.path.join(CACHE_DIR, ".git")):
        cmd = ["git", "-C", CACHE_DIR, "pull", "--ff-only", "--depth", "1"]
    else:
        os.makedirs(os.path.dirname(CACHE_DIR), exist_ok=True)
        cmd = ["git", "clone", "--depth", "1", UPSTREAM_URL, CACHE_DIR]
    print(f"[*] {' '.join(cmd)}")
    subprocess.run(cmd, check=True)
    return CACHE_DIR


def rebuild_index_and_lint():
    print("[*] 重建 pocs/index.json ...")
    subprocess.run([sys.executable,
                    os.path.join(ROOT, "tools", "build_poc_index.py")],
                   check=True)
    print("[*] poc_lint 校验（上游模板的既有问题只报告，不阻断）...")
    subprocess.run([sys.executable,
                    os.path.join(ROOT, "tools", "poc_lint.py"), "--quiet"])


def main(argv=None):
    ap = argparse.ArgumentParser(description="PoC 模板增量更新（保留本地补丁）")
    ap.add_argument("--from", dest="src", metavar="DIR",
                    help="本地 nuclei-templates 检出目录（缺省 git 拉取上游）")
    ap.add_argument("--dry-run", action="store_true", help="只报告差异，不写盘")
    ap.add_argument("--no-index", action="store_true",
                    help="同步后不重建索引/不跑 lint")
    ap.add_argument("--record-patches", action="store_true",
                    help="以源目录为上游基线，记录本地补丁清单后退出")
    ap.add_argument("--force-upstream", action="store_true",
                    help="放弃本地补丁保留，完全以上游为准（慎用）")
    ap.add_argument("--allow-mass-delete", action="store_true",
                    help="放行超过删除保护阈值的大批删除（源为空仍拒绝）")
    args = ap.parse_args(argv)

    src = args.src or fetch_upstream()
    if not os.path.isdir(src):
        print(f"[!] 源目录不存在: {src}")
        return 2

    if args.record_patches:
        try:
            patches = record_patches(src, dry_run=args.dry_run)
        except SyncRefused as e:
            print(f"[!] {e}")
            return 2
        kinds = {}
        for entry in patches.values():
            kinds[entry["type"]] = kinds.get(entry["type"], 0) + 1
        verb = "将记录" if args.dry_run else "已记录"
        print(f"{verb}本地补丁 {len(patches)} 条 {kinds} -> {MANIFEST_PATH}")
        for rel in sorted(patches)[:20]:
            print(f"  {patches[rel]['type']}: {rel}")
        if len(patches) > 20:
            print(f"  ... 共 {len(patches)} 条")
        return 0

    try:
        added, updated, removed, preserved, conflicts = sync(
            src, dry_run=args.dry_run, force_upstream=args.force_upstream,
            allow_mass_delete=args.allow_mass_delete)
    except SyncRefused as e:
        print(f"[!] {e}")
        return 2
    verb = "将" if args.dry_run else "已"
    print(f"{verb}新增 {len(added)}，{verb}更新 {len(updated)}，"
          f"{verb}删除 {len(removed)}（目标 pocs/nuclei/）")
    for label, items in (("新增", added), ("更新", updated), ("删除", removed)):
        for rel in items[:20]:
            print(f"  {label}: {rel}")
        if len(items) > 20:
            print(f"  {label}: ... 共 {len(items)} 个")
    if preserved:
        print(f"本地补丁保留 {len(preserved)} 条：")
        for rel, note in preserved[:20]:
            print(f"  保留: {rel}（{note}）")
        if len(preserved) > 20:
            print(f"  ... 共 {len(preserved)} 条")
    if conflicts:
        print(f"[!] 冲突 {len(conflicts)} 条（本地版未被覆盖，需人工处理）：")
        for rel, note in conflicts:
            print(f"  冲突: {rel}（{note}）")
    if not args.dry_run and not args.no_index and (added or updated or removed):
        rebuild_index_and_lint()
    return 1 if conflicts else 0


if __name__ == "__main__":
    sys.exit(main())
