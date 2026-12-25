"""
备份/导出文件暴露检测（只读 GET + 内容签名核验）

猜常见备份文件名（整站压缩包、数据库导出、配置/源码 .bak），
命中必须过内容签名：zip/gzip 魔数、SQL dump 标记、PHP 源码
标记、.env 键值形态——只看 200 不报，软 404 一律过滤。
匿名会话探测（anonymous=True）：报的是「未登录可下载」，
不是「登录后能下自己的备份」。纯检测，不下载整包利用内容
（只读响应头/前部字节判签名）。passive 模式下 probe_get
框架拦截，不发猜路径请求。
Author: 火柴 | GitHub: huocai250
"""
import re

from core.categories import Category
from core.colors import log
from core.scanner import BaseScanner

# (路径, 签名类型, 等级, 说明)
CHECKS = [
    ("/backup.zip", "zip", "HIGH", "整站备份压缩包"),
    ("/www.zip", "zip", "HIGH", "整站备份压缩包"),
    ("/site.zip", "zip", "HIGH", "整站备份压缩包"),
    ("/web.zip", "zip", "HIGH", "整站备份压缩包"),
    ("/backup.tar.gz", "gzip", "HIGH", "整站备份压缩包"),
    ("/www.tar.gz", "gzip", "HIGH", "整站备份压缩包"),
    ("/backup.sql", "sql", "CRITICAL", "数据库导出"),
    ("/database.sql", "sql", "CRITICAL", "数据库导出"),
    ("/db.sql", "sql", "CRITICAL", "数据库导出"),
    ("/dump.sql", "sql", "CRITICAL", "数据库导出"),
    ("/data.sql", "sql", "CRITICAL", "数据库导出"),
    ("/backup.sql.gz", "gzip", "CRITICAL", "数据库导出（压缩）"),
    ("/wp-config.php.bak", "php", "CRITICAL", "WordPress 配置备份"),
    ("/config.php.bak", "php", "HIGH", "配置文件备份"),
    ("/config.bak", "anytext", "MEDIUM", "配置文件备份"),
    ("/index.php.bak", "php", "MEDIUM", "源码备份"),
    ("/.env.bak", "env", "CRITICAL", ".env 备份"),
    ("/.env.old", "env", "CRITICAL", ".env 旧文件"),
    ("/.env.save", "env", "CRITICAL", ".env 编辑器残留"),
    ("/composer.json.bak", "json", "LOW", "依赖清单备份"),
    ("/backup/", "listing", "MEDIUM", "备份目录列表"),
    ("/backups/", "listing", "MEDIUM", "备份目录列表"),
]

_SQL_SIGNS = ("INSERT INTO", "CREATE TABLE", "mysqldump", "PostgreSQL database dump",
              "-- Dump", "DROP TABLE IF EXISTS")
_ENV_RE = re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=\s*\S+")


def signature_ok(kind: str, content: bytes, text: str) -> bool:
    """纯函数：响应内容是否符合该备份类型的签名。"""
    content = content or b""
    text = text or ""
    if kind == "zip":
        return content[:4] == b"PK\x03\x04"
    if kind == "gzip":
        return content[:3] == b"\x1f\x8b\x08"
    if kind == "sql":
        return any(s in text for s in _SQL_SIGNS)
    if kind == "php":
        return "<?php" in text
    if kind == "env":
        return bool(_ENV_RE.search(text))
    if kind == "json":
        return text.lstrip().startswith("{") and '"require"' in text
    if kind == "listing":
        return "Index of" in text or "Directory listing" in text
    if kind == "anytext":
        # 配置备份：非 HTML 的纯文本且含键值/配置字样，避免兜底页误报
        low = text.lower()
        return ("<html" not in low and len(text.strip()) > 20
                and any(k in low for k in ("password", "passwd", "secret",
                                           "host", "database", "db_")))
    return False


class BackupFilesScanner(BaseScanner):
    name = "backupfiles"
    passive = True          # 猜路径走 probe_get，被动模式框架拦截

    @classmethod
    def payloads(cls) -> int:
        return len(CHECKS)

    def run(self):
        log("INFO", "备份/导出文件暴露检测（匿名只读 + 签名核验）...")
        self.calibrate_soft404()
        self.map(self._check, CHECKS)

    def _check(self, entry):
        path, kind, sev, desc = entry
        r = self.probe_get(self.url(path), anonymous=True,
                           allow_redirects=False)
        if r is None or r.status_code != 200 or self.is_soft404(r):
            return None
        if not signature_ok(kind, r.content, r.text or ""):
            return None
        self.add(Category.EXPOSURE, sev,
                 f"备份文件未授权可下载: {path}（{desc}，内容签名核验通过；"
                 "备份常含源码/数据库/凭据，应移出 Web 根目录）",
                 evidence=f"HTTP 200 {path}，{len(r.content or b'')} 字节",
                 url=r.url, confidence="确认", tag=f"backup:{path}")
        log("VULN", f"[备份文件] {path}")
        return path
