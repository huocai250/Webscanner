"""
误报标记（功能 23）：--mark-fp 逻辑与规则库同类降级。

扫描器再怎么降噪也会有误报。人工确认某条是误报后，应该：

1. 这条本身不再出现在报告里（精确抑制）；
2. **同类的其它发现自动降级**——同一模块在同一站点往往以同一
   姿势误报一串（例如软 404 导致的 30 条「文件暴露」），逐条
   标记不现实。降级 = 严重等级降一档 + 置信度降为「疑似」，
   并标注原因，保留可见但不进高危清单；
3. 规则持久化成规则库，下次扫描同一目标直接套用。

规则作用域（scope）：

- ``exact``           只抑制这一条（分类+描述+URL 全等）；
- ``category_detail`` 同分类+同描述模板（默认）：精确条抑制，
                      同类条降级。描述模板会抹掉数字/URL/引号内
                      payload，「/backup1.zip 暴露」与
                      「/backup2.zip 暴露」视为同类；
- ``category_host``   同分类+同主机：精确条抑制，同主机同类降级；
- ``category``        同分类全部降级（慎用，适合整类不适用时）。

用法::

    store = FalsePositiveStore("fp.db")
    store.mark(finding, reason="软404误报")          # 默认 category_detail
    kept, affected = store.apply(findings)           # 下次扫描套用
    stats = store.apply_to_result(scan_result)

CLI（供 main 接入，见 add_mark_fp_arguments / handle_mark_fp_args）::

    --mark-fp <下标|指纹前缀|关键词> --fp-report report.json
    --fp-db fp.db --fp-reason "软404" --fp-scope category_detail
    --list-fp / --unmark-fp <规则id>

Author: 火柴 | GitHub: huocai250
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Iterable, Optional
from urllib.parse import urlparse

SCOPES = ("exact", "category_detail", "category_host", "category")
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
# 降级一档的映射（INFO 已是最低，保持）
DOWNGRADE = {"CRITICAL": "HIGH", "HIGH": "MEDIUM", "MEDIUM": "LOW",
             "LOW": "INFO", "INFO": "INFO"}

_NUMBERS = re.compile(r"\d+(?:\.\d+)?")
# 路径：完整 URL 或以 / 开头的路径（前须是空白/引号/冒号/括号等边界，
# 避免把 a/b、日期 2026/01 这类斜杠误当路径）
_PATHS = re.compile(
    r"https?://[^\s/'\"`]+(/[^\s'\"`]*)?"
    r"|(?<=[\s'\"`:：(（\[])\/[^\s'\"`]*"
    r"|^\/[^\s'\"`]*")
# 引号 payload 抹掉，但引号里是路径时保留其结构（见 _path_template）
_QUOTED = re.compile(r"['\"`](?!/)[^'\"`]{1,80}['\"`]")
_SPACES = re.compile(r"\s+")
_EXT = re.compile(r"(\.[A-Za-z0-9]{1,10})$")

DEFAULT_TTL_DAYS = 90          # 规则默认 90 天过期，过期不套用


def _path_template(path: str) -> str:
    """路径结构模板：保留第一段与扩展名，其余段折叠。

    /backup1.zip 与 /backup2.zip -> /backup0.zip（数字随后抹 0）同类；
    /admin 与 /backup 不同；/admin/users/1 与 /admin/roles/2
    -> /admin/* 同类；/files/a.zip 与 /files/b.txt 扩展名不同。
    不再把全部路径抹成 /*，避免一类误报连坐无关路径。
    """
    path = str(path or "").split("?")[0].split("#")[0]
    segments = [seg for seg in path.split("/") if seg]
    if not segments:
        return "/"
    first = segments[0]
    if len(segments) == 1:
        return "/" + first
    match = _EXT.search(segments[-1])
    return f"/{first}/*{match.group(1) if match else ''}"


def detail_template(detail: str) -> str:
    """描述模板：路径保留第一段/扩展名结构，抹引号 payload/数字。

    「路径 /backup1.zip 可访问 (200, 1234 字节)」与「路径
    /backup2.zip 可访问 (200, 987 字节)」模板相同；「/admin
    可访问」与「/backup 可访问」模板不同，不再同类连坐。
    """
    text = str(detail or "")

    def _sub_path(match):
        path = match.group(1) if match.group(1) is not None \
            else match.group(0)
        return _path_template(path or "/")

    text = _PATHS.sub(_sub_path, text)
    text = _QUOTED.sub("'/*'", text)
    text = _NUMBERS.sub("0", text)
    return _SPACES.sub(" ", text).strip().lower()


def _field(finding, name, default=""):
    if isinstance(finding, dict):
        return finding.get(name, default)
    return getattr(finding, name, default)


def host_of(url: str) -> str:
    return (urlparse(str(url or "")).hostname or "").lower()


def finding_key(finding) -> tuple:
    """精确键：(分类, 描述, URL)。"""
    return (str(_field(finding, "category") or ""),
            str(_field(finding, "detail") or ""),
            str(_field(finding, "url") or ""))


def fingerprint(finding) -> str:
    """稳定指纹（--mark-fp 可用前缀定位）。"""
    raw = "\x1f".join(finding_key(finding))
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:32]


@dataclass
class FPRule:
    id: Optional[int]
    scope: str
    category: str
    detail: str = ""
    detail_template: str = ""
    url: str = ""
    host: str = ""
    fingerprint: str = ""
    reason: str = ""
    created_at: float = 0.0
    hits: int = 0
    expires_at: float = 0.0        # 0/None = 不过期（旧库迁移后回填）
    last_hit_at: float = 0.0

    def is_expired(self, now: float = None) -> bool:
        return bool(self.expires_at) and \
            self.expires_at <= (time.time() if now is None else now)

    def match(self, finding) -> Optional[str]:
        """返回 'suppress'（精确命中）/ 'downgrade'（同类命中）/ None。"""
        category = str(_field(finding, "category") or "")
        if category != self.category:
            return None
        if finding_key(finding) == (self.category, self.detail, self.url):
            return "suppress"
        if self.scope == "exact":
            return None
        if self.scope == "category":
            return "downgrade"
        if self.scope == "category_host":
            return "downgrade" if host_of(_field(finding, "url")) == self.host \
                and self.host else None
        # category_detail（默认）
        if detail_template(_field(finding, "detail")) == self.detail_template:
            # 同模板但不同主机也降级：误报姿势与站点无关时同样成立；
            # 规则带 host 且发现也有 host、两者不同则不降（防跨站误伤）
            finding_host = host_of(_field(finding, "url"))
            if self.host and finding_host and finding_host != self.host:
                return None
            return "downgrade"
        return None

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in (
            "id", "scope", "category", "detail", "detail_template", "url",
            "host", "fingerprint", "reason", "created_at", "hits",
            "expires_at", "last_hit_at")}


SCHEMA = """
CREATE TABLE IF NOT EXISTS fp_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    category TEXT NOT NULL,
    detail TEXT,
    detail_template TEXT,
    url TEXT,
    host TEXT,
    fingerprint TEXT,
    reason TEXT,
    created_at REAL NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    expires_at REAL,
    last_hit_at REAL,
    UNIQUE(scope, category, detail, url)
);
CREATE INDEX IF NOT EXISTS idx_fp_category ON fp_rules(category);
"""


class FalsePositiveStore:
    """误报规则库（SQLite）。线程安全。"""

    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            parent = os.path.dirname(os.path.abspath(path))
            if parent:
                os.makedirs(parent, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self._lock = threading.RLock()
        self._migrate()
        self.conn.commit()

    def _migrate(self):
        """旧库兼容：补 expires_at/last_hit_at 列并回填。

        旧规则无过期时间时按 created_at + 90 天回填（已超龄的
        旧规则随即过期、不再套用）；detail_template 按新结构
        规则重算，避免旧模板（全部路径抹 /*）继续连坐。
        """
        cols = {r[1] for r in
                self.conn.execute("PRAGMA table_info(fp_rules)")}
        if "expires_at" not in cols:
            self.conn.execute(
                "ALTER TABLE fp_rules ADD COLUMN expires_at REAL")
        if "last_hit_at" not in cols:
            self.conn.execute(
                "ALTER TABLE fp_rules ADD COLUMN last_hit_at REAL")
        self.conn.execute(
            "UPDATE fp_rules SET expires_at = created_at + ?"
            " WHERE expires_at IS NULL",
            (DEFAULT_TTL_DAYS * 86400,))
        for row in self.conn.execute(
                "SELECT id, detail, detail_template FROM fp_rules"):
            template = detail_template(row[1] or "")
            if template != (row[2] or ""):
                self.conn.execute(
                    "UPDATE fp_rules SET detail_template=? WHERE id=?",
                    (template, row[0]))

    def close(self):
        with self._lock:
            try:
                self.conn.close()
            except Exception:                           # noqa: BLE001
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    # ---- 标记 / 撤销 -------------------------------------------------
    def mark(self, finding, *, reason: str = "",
             scope: str = "category_detail",
             confirm_category: bool = False,
             ttl_days: float = DEFAULT_TTL_DAYS) -> FPRule:
        """把一条发现标记为误报并落规则（重复标记更新原因并续期）。

        scope="category" 会降级整类发现，须显式 confirm_category=True
        二次确认，否则报错——防手滑把整类真漏洞压下去。
        ttl_days=None 表示永不过期；默认 90 天。
        """
        if scope not in SCOPES:
            raise ValueError(f"未知作用域: {scope!r}（应为 {SCOPES}）")
        if scope == "category" and not confirm_category:
            raise ValueError(
                "scope=category 会降级整类发现，须二次确认"
                "（confirm_category=True / CLI --fp-confirm-category）")
        category, detail, url = finding_key(finding)
        if not category:
            raise ValueError("发现缺少 category，无法标记误报")
        rule = FPRule(
            id=None, scope=scope, category=category, detail=detail,
            detail_template=detail_template(detail), url=url,
            host=host_of(url), fingerprint=fingerprint(finding),
            reason=str(reason or ""), created_at=time.time(),
            expires_at=(time.time() + ttl_days * 86400
                        if ttl_days else 0.0))
        with self._lock:
            self.conn.execute(
                "INSERT INTO fp_rules(scope,category,detail,detail_template,"
                "url,host,fingerprint,reason,created_at,expires_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?)"
                " ON CONFLICT(scope,category,detail,url) DO UPDATE SET"
                " reason=excluded.reason,"
                " detail_template=excluded.detail_template,"
                " expires_at=excluded.expires_at",
                (rule.scope, rule.category, rule.detail,
                 rule.detail_template, rule.url, rule.host,
                 rule.fingerprint, rule.reason, rule.created_at,
                 rule.expires_at or None))
            self.conn.commit()
            row = self.conn.execute(
                "SELECT id FROM fp_rules WHERE scope=? AND category=?"
                " AND detail=? AND url=?",
                (rule.scope, rule.category, rule.detail, rule.url)).fetchone()
            rule.id = row[0] if row else None
        return rule

    def unmark(self, rule_id) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM fp_rules WHERE id=?",
                                    (int(rule_id),))
            self.conn.commit()
            return cur.rowcount > 0

    def rules(self, *, category: str = None) -> list:
        sql = "SELECT * FROM fp_rules"
        params: list = []
        if category:
            sql += " WHERE category=?"
            params.append(category)
        sql += " ORDER BY id"
        with self._lock:
            rows = self.conn.execute(sql, params).fetchall()
        return [FPRule(
            id=r["id"], scope=r["scope"], category=r["category"],
            detail=r["detail"] or "", detail_template=r["detail_template"] or "",
            url=r["url"] or "", host=r["host"] or "",
            fingerprint=r["fingerprint"] or "", reason=r["reason"] or "",
            created_at=r["created_at"], hits=r["hits"],
            expires_at=r["expires_at"] or 0.0,
            last_hit_at=r["last_hit_at"] or 0.0) for r in rows]

    # ---- 套用 --------------------------------------------------------
    def verdict(self, finding, rules: list = None):
        """单条判定：返回 (action|None, rule|None)。抑制优先于降级。"""
        downgrade_rule = None
        for rule in (rules if rules is not None else self.rules()):
            if rule.is_expired():
                continue                    # 过期规则不套用
            action = rule.match(finding)
            if action == "suppress":
                return "suppress", rule
            if action == "downgrade" and downgrade_rule is None:
                downgrade_rule = rule
        if downgrade_rule is not None:
            return "downgrade", downgrade_rule
        return None, None

    @staticmethod
    def _downgrade_in_place(finding, rule: FPRule) -> None:
        old = str(_field(finding, "severity") or "MEDIUM").upper()
        new = DOWNGRADE.get(old, old)
        note = f"误报规则#{rule.id}同类降级" + (
            f"：{rule.reason}" if rule.reason else "")
        if isinstance(finding, dict):
            finding["severity"] = new
            finding["confidence"] = "疑似"
            finding["downgraded_from"] = old
            finding["false_positive_rule"] = rule.id
            finding["false_positive_note"] = note
        else:
            finding.severity = new
            finding.confidence = "疑似"
            finding.downgraded_from = old
            finding.false_positive_rule = rule.id
            finding.false_positive_note = note

    def apply(self, findings: Iterable, *, downgrade: bool = True):
        """套用规则库：返回 (kept, affected)。

        kept：保留的发现（同类已原地降级并标注）；affected：每条
        受影响发现的说明 [{action, category, detail, url, rule_id,
        reason}]，含被抑制的（不在 kept 里）。规则命中计数落库。
        """
        rules = self.rules()
        kept, affected, hit_ids = [], [], []
        for finding in findings or []:
            action, rule = self.verdict(finding, rules)
            if action is None or (action == "downgrade" and not downgrade):
                kept.append(finding)
                continue
            hit_ids.append(rule.id)
            affected.append({
                "action": action,
                "category": str(_field(finding, "category") or ""),
                "detail": str(_field(finding, "detail") or ""),
                "url": str(_field(finding, "url") or ""),
                "rule_id": rule.id, "reason": rule.reason,
                "hit_at": time.time(),
            })
            if action == "downgrade":
                self._downgrade_in_place(finding, rule)
                kept.append(finding)
            # suppress：不进 kept
        if hit_ids:
            with self._lock:
                now = time.time()
                self.conn.executemany(
                    "UPDATE fp_rules SET hits=hits+1, last_hit_at=?"
                    " WHERE id=?",
                    [(now, i) for i in hit_ids if i is not None])
                self.conn.commit()
        return kept, affected

    def apply_to_result(self, result, *, downgrade: bool = True) -> dict:
        """套用到 ScanResult（原地过滤 findings，审计落 result）。

        _seen 取原集与保留发现键的并集：续跑基线（--resume 载入的
        历史键）与被抑制条目的键都不能丢，否则后续模块/续跑会把
        已知/已抑制发现重新报出来。
        """
        kept, affected = self.apply(list(result.findings),
                                    downgrade=downgrade)
        result.findings = kept
        if hasattr(result, "_seen"):
            result._seen = set(result._seen) | \
                {f.key() for f in kept if hasattr(f, "key")}
        audit = getattr(result, "false_positive_audit", None)
        if isinstance(audit, list):
            audit.extend(affected)
        else:
            result.false_positive_audit = list(affected)
        return {
            "suppressed": sum(1 for a in affected
                              if a["action"] == "suppress"),
            "downgraded": sum(1 for a in affected
                              if a["action"] == "downgrade"),
            "affected": affected,
            "audit": affected,
        }


def default_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".webscanner",
                        "false_positives.db")


def select_finding(findings: list, selector) -> Optional[int]:
    """按下标 / 指纹前缀 / 关键词定位发现，返回下标或 None。

    selector 为纯数字且在范围内按下标；否则先按指纹前缀匹配，
    再按 category/detail/url 子串匹配（取第一条）。
    """
    text = str(selector).strip()
    if text.isdigit() and int(text) < len(findings):
        return int(text)
    for i, finding in enumerate(findings):
        if fingerprint(finding).startswith(text.lower()):
            return i
    lowered = text.lower()
    for i, finding in enumerate(findings):
        haystack = " ".join(finding_key(finding)).lower()
        if lowered in haystack:
            return i
    return None


def mark_fp_in_report(report_path: str, selector, store: FalsePositiveStore,
                      *, reason: str = "", scope: str = "category_detail",
                      confirm_category: bool = False,
                      write_back: bool = True) -> dict:
    """在 JSON 报告里定位发现、落规则，并把同类降级写回报告。

    返回 {rule, matched_index, suppressed, downgraded}；
    定位不到抛 ValueError（不静默失败）。
    """
    with open(report_path, "r", encoding="utf-8") as fh:
        report = json.load(fh)
    findings = report.get("findings") if isinstance(report, dict) else None
    if not isinstance(findings, list):
        raise ValueError("报告里没有 findings 列表，无法标记误报")
    index = select_finding(findings, selector)
    if index is None:
        raise ValueError(f"未找到匹配 {selector!r} 的发现")
    rule = store.mark(findings[index], reason=reason, scope=scope,
                      confirm_category=confirm_category)
    kept, affected = store.apply(findings)
    if write_back:
        report["findings"] = kept
        if isinstance(report.get("summary"), dict):
            counts = {s: 0 for s in SEVERITIES}
            for item in kept:
                sev = str(item.get("severity") or "").upper()
                if sev in counts:
                    counts[sev] += 1
            report["summary"].update(counts)
        report.setdefault("false_positive", []).append({
            "rule_id": rule.id, "scope": rule.scope, "reason": rule.reason,
            "category": rule.category, "detail": rule.detail,
            "url": rule.url, "affected": affected,
        })
        with open(report_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)
    return {
        "rule": rule.to_dict(), "matched_index": index,
        "suppressed": sum(1 for a in affected if a["action"] == "suppress"),
        "downgraded": sum(1 for a in affected if a["action"] == "downgrade"),
        "affected": affected,
    }


# ---- CLI 接入（供 main 调用） ------------------------------------------

def add_mark_fp_arguments(parser) -> None:
    group = parser.add_argument_group("误报标记")
    group.add_argument("--mark-fp", metavar="SELECTOR",
                       help="把报告中某条发现标记为误报（下标/指纹前缀/关键词），"
                            "同类发现自动降级")
    group.add_argument("--fp-report", metavar="REPORT_JSON",
                       help="--mark-fp 作用的 JSON 报告路径")
    group.add_argument("--fp-db", metavar="PATH",
                       help=f"误报规则库路径（默认 {default_path()}）")
    group.add_argument("--fp-reason", metavar="TEXT", default="",
                       help="误报原因（写入规则与降级标注）")
    group.add_argument("--fp-scope", choices=SCOPES,
                       default="category_detail",
                       help="规则作用域（默认 category_detail 同类降级）")
    group.add_argument("--fp-confirm-category", action="store_true",
                       help="二次确认 --fp-scope category（整类降级）；"
                            "未给此标志时 category 作用域直接报错")
    group.add_argument("--no-fp", action="store_true",
                       help="扫描时不套用误报规则库（默认套用"
                            f" {default_path()}，存在时）")
    group.add_argument("--list-fp", action="store_true",
                       help="列出误报规则库后退出")
    group.add_argument("--unmark-fp", metavar="RULE_ID", type=int,
                       help="删除指定误报规则")


def handle_mark_fp_args(args, *, out=print) -> int:
    """main 接入点：处理 --mark-fp/--list-fp/--unmark-fp。

    无相关参数返回 -1（main 继续正常扫描）；处理完返回退出码。
    扫描前套用规则：``store = FalsePositiveStore(args.fp_db or
    default_path()); store.apply_to_result(result)``。
    """
    mark = getattr(args, "mark_fp", None)
    list_fp = getattr(args, "list_fp", False)
    unmark = getattr(args, "unmark_fp", None)
    if mark is None and not list_fp and unmark is None:
        return -1
    store = FalsePositiveStore(getattr(args, "fp_db", None) or default_path())
    try:
        if list_fp:
            rules = store.rules()
            if not rules:
                out("误报规则库为空")
            for rule in rules:
                state = "已过期" if rule.is_expired() else "有效"
                out(f"#{rule.id} [{rule.scope}] {rule.category} "
                    f"{rule.detail} @ {rule.url} 命中 {rule.hits} 次"
                    f" [{state}]"
                    + (f"（{rule.reason}）" if rule.reason else ""))
            return 0
        if unmark is not None:
            ok = store.unmark(unmark)
            out(f"规则 #{unmark} {'已删除' if ok else '不存在'}")
            return 0 if ok else 1
        report_path = getattr(args, "fp_report", None)
        if not report_path:
            out("--mark-fp 需要配合 --fp-report <报告JSON>")
            return 2
        scope = getattr(args, "fp_scope", "category_detail") \
            or "category_detail"
        confirm = bool(getattr(args, "fp_confirm_category", False))
        if scope == "category" and not confirm:
            out("--fp-scope category 会降级整类发现，须加"
                " --fp-confirm-category 二次确认")
            return 2
        outcome = mark_fp_in_report(
            report_path, mark, store,
            reason=getattr(args, "fp_reason", "") or "",
            scope=scope, confirm_category=confirm)
        rule = outcome["rule"]
        out(f"已标记误报：规则 #{rule['id']} [{rule['scope']}] "
            f"{rule['category']} {rule['detail']}")
        out(f"报告已更新：抑制 {outcome['suppressed']} 条，"
            f"同类降级 {outcome['downgraded']} 条")
        return 0
    finally:
        store.close()


__all__ = [
    "FalsePositiveStore", "FPRule", "detail_template", "fingerprint",
    "finding_key", "host_of", "select_finding", "mark_fp_in_report",
    "default_path", "add_mark_fp_arguments", "handle_mark_fp_args",
    "SCOPES", "DOWNGRADE", "DEFAULT_TTL_DAYS",
]
