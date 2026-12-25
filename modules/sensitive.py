"""
敏感信息泄露检测模块
Author: 火柴 | GitHub: huocai250

v12.1 修复：
  * 暴露文件必须命中「文件内容签名」才算暴露（原来任意 200 + 长度>10 就报
    CRITICAL，捕获式站点会把 13 个文件全部误报）；
  * 与软 404 样本一致的响应直接丢弃；
  * 邮箱/手机/内网 IP/身份证/信用卡交给 modules/pii.py（脱敏输出），
    这里只留真正的凭据类特征，避免首页误报；
  * 证据脱敏，不再把密码原文写进报告。
"""
import re
from core.scanner import BaseScanner
from core.colors import log

# 仅保留「看到就等于泄露密钥」的特征；PII 类交给 pii 模块
PATTERNS = {
    "AWS Access Key":      (r'AKIA[0-9A-Z]{16}',                            "CRITICAL"),
    "AWS Secret Key":      (r'(?i)aws[_\-\s]?secret[_\-\s]?key\s*[=:]\s*\S{20,}', "CRITICAL"),
    "Private Key":         (r'-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----',  "CRITICAL"),
    "Password in Source":  (r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']([^"\']{6,})["\']', "HIGH"),
    "Database URL":        (r'(?i)(mysql|postgres|mongodb|redis)://[^\s"\'<>]+', "HIGH"),
    "API Key":             (r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']?[A-Za-z0-9\-_]{20,}', "HIGH"),
    "JWT Token":           (r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', "HIGH"),
    "Google API Key":      (r'AIza[0-9A-Za-z\-_]{35}',                     "HIGH"),
    "Stripe Key":          (r'sk_live_[0-9a-zA-Z]{24}',                    "CRITICAL"),
    "GitHub Token":        (r'ghp_[0-9A-Za-z]{36}',                        "CRITICAL"),
    "Slack Token":         (r'xox[baprs]-[0-9A-Za-z\-]{10,}',              "CRITICAL"),
}

# 每个暴露文件都要有「内容签名」：只看 HTTP 200 无法区分真实文件和站点的
# 兜底页面（SPA/捕获式路由会对任意路径返回 200）。
FILE_SIGS = {
    ".git/HEAD":         (r"ref:",),
    ".git/config":       (r"\[core\]", r"\[remote "),
    ".env":              (r"(?m)^[A-Za-z_][A-Za-z0-9_]{2,}\s*=",),
    ".env.local":        (r"(?m)^[A-Za-z_][A-Za-z0-9_]{2,}\s*=",),
    "composer.json":     (r'"require"', r'"autoload"', r'"name"\s*:'),
    "package.json":      (r'"name"\s*:', r'"dependencies"', r'"version"\s*:'),
    ".DS_Store":         (r"Bud1",),
    "phpinfo.php":       (r"PHP Version", r"phpinfo\(\)", r"PHP License"),
    "web.config":        (r"<configuration", r"<system\.web"),
    ".htpasswd":         (r"(?m)^[A-Za-z0-9_.\-]{1,64}:\$?[A-Za-z0-9./$]{6,}",),
    "wp-config.php.bak": (r"DB_NAME", r"DB_PASSWORD", r"table_prefix"),
    "backup.sql":        (r"INSERT INTO", r"CREATE TABLE", r"mysqldump", r"-- MySQL dump"),
    "dump.sql":          (r"INSERT INTO", r"CREATE TABLE", r"mysqldump", r"-- MySQL dump"),
}

EXPOSED_FILES = [
    (".git/HEAD",          "CRITICAL", ".git 目录暴露，可能导致源码泄露"),
    (".git/config",        "CRITICAL", ".git/config 暴露，包含仓库配置"),
    (".env",               "CRITICAL", ".env 配置文件暴露，含密钥/数据库凭据"),
    (".env.local",         "CRITICAL", ".env.local 文件暴露"),
    ("composer.json",      "LOW",      "composer.json 暴露，泄露依赖信息"),
    ("package.json",       "LOW",      "package.json 暴露，泄露依赖信息"),
    (".DS_Store",          "LOW",      ".DS_Store 暴露，泄露目录结构"),
    ("phpinfo.php",        "HIGH",     "phpinfo 页面暴露，泄露服务器配置"),
    ("web.config",         "HIGH",     "web.config 暴露，可能含密钥"),
    (".htpasswd",          "CRITICAL", ".htpasswd 暴露，含加密密码"),
    ("wp-config.php.bak",  "CRITICAL", "WordPress 配置备份文件"),
    ("backup.sql",         "CRITICAL", "数据库备份文件暴露"),
    ("dump.sql",           "CRITICAL", "SQL dump 文件暴露"),
]


def _mask(text: str, keep: int = 6) -> str:
    """把命中片段脱敏后再写进报告（避免报告本身成为凭据泄露源）。"""
    text = text or ""
    if len(text) <= keep + 4:
        return text[:2] + "***"
    return f"{text[:keep]}…{text[-2:]}（{len(text)} 字符）"


def _sig_hit(path: str, body: str) -> bool:
    sigs = FILE_SIGS.get(path, ())
    for sig in sigs:
        try:
            if re.search(sig, body):
                return True
        except re.error:
            continue
    return False


class SensitiveInfoScanner(BaseScanner):
    name = "sensitive"
    passive = True

    def run(self):
        log("INFO", "敏感信息泄露检测...")
        self._scan_page()
        self.calibrate_soft404()
        self.map(self._check_file, EXPOSED_FILES)

    def _scan_page(self):
        r = self.baseline()
        if r is None:
            return
        for name, (pattern, severity) in PATTERNS.items():
            matches = re.findall(pattern, r.text)
            if matches:
                sample = str(matches[0])
                icon = "VULN" if severity in ["CRITICAL", "HIGH"] else "WARN"
                log(icon, f"[敏感信息] {name} ({len(matches)} 处匹配)")
                self.add("敏感信息泄露", severity,
                         f"源码/响应中发现 {name} ({len(matches)} 处)",
                         _mask(sample), url=self.target,
                         tag=f"secret:{name}")

    def _check_file(self, entry):
        path, severity, desc = entry
        url = self.url(path)
        # 猜测敏感文件走 probe_get：被动不发（get 直连会绕过被动拦截）
        r = self.probe_get(url, allow_redirects=False)
        if r is None or r.status_code != 200:
            return None
        body = r.text or ""
        if len(body) < 10:
            return None
        if not _sig_hit(path, body):
            return None                  # 内容对不上：兜底页 / 软 404
        if self.is_soft404(r):
            return None
        log("VULN", f"[文件暴露] {path} → {desc}")
        self.add("文件暴露", severity, desc,
                 evidence=_mask(body.strip()[:120], keep=40),
                 url=url, tag=f"file:{path}")
        return url
