"""
目录与文件枚举模块
Author: 火柴 | GitHub: huocai250
v4.0: 适配新基类；用基线 404 长度过滤软 404（wildcard 响应）
A组: 字典分级（quick/standard/deep，config.dirbust_level，默认 standard；
     自定义字典并入所选级别）；软 404 多样本校准（随机目录/文件/JSON
     三类探针，状态+正文相似度+重定向落点三重判定，子目录单独校准）；
     递归控制（config.dirbust_depth 总层数默认 2，<=1 不递归；
     config.dirbust_max_requests 总请求上限默认 1500，递归只用 quick
     字典且每层最多跟进 20 个目录，visited 去重防环）。
     passive=False 不变，被动模式引擎不跑、直接调用也守卫。
"""
import os
import random
import string
import threading
from urllib.parse import urlparse

from core.scanner import BaseScanner, body_similarity, normalize_body
from core.colors import log, Colors


BUILTIN_WORDLIST = [
    "admin", "administrator", "admin.php", "admin.html", "admin/login",
    "manage", "manager", "dashboard", "backend", "panel", "control",
    "adminpanel", "admin_area", "admin-console", "superadmin",
    "api", "api/v1", "api/v2", "api/v3", "graphql", "rest",
    "swagger", "swagger-ui", "swagger-ui.html", "swagger.json",
    "api-docs", "openapi.json", "openapi.yaml", "redoc",
    ".git", ".git/HEAD", ".git/config", ".git/index",
    ".env", ".env.local", ".env.production", ".env.backup",
    ".htaccess", ".htpasswd", ".bash_history", ".ssh/id_rsa",
    "web.config", "app.config", "config.php", "config.json",
    "configuration.php", "settings.py", "settings.php",
    "database.yml", "db.php", "database.php",
    "composer.json", "package.json", "yarn.lock", "Gemfile",
    "phpinfo.php", "info.php", "test.php", "debug.php", "phptest.php",
    "php.php", "eval.php", "shell.php", "cmd.php", "exec.php",
    "readme.md", "README.md", "README.txt", "CHANGELOG.md",
    "LICENSE", "INSTALL.md", "SECURITY.md",
    "backup", "backup.zip", "backup.tar.gz", "backup.sql",
    "db.sql", "database.sql", "dump.sql", "site.zip",
    "www.zip", "html.zip", "old", "bak", "temp", "tmp",
    "upload", "uploads", "files", "file", "media", "images",
    "img", "static", "assets", "resources",
    "logs", "log", "error.log", "access.log", "debug.log",
    "application.log", "server.log", "php_error.log",
    "wp-admin", "wp-login.php", "wp-config.php", "xmlrpc.php",
    "wp-content/debug.log",
    "phpmyadmin", "pma", "myadmin", "mysql", "mysqladmin",
    "adminer.php", "adminer",
    "actuator", "actuator/env", "actuator/health", "actuator/mappings",
    "actuator/trace", "actuator/dump", "actuator/beans", "actuator/metrics",
    "health", "status", "metrics", "monitor", "ping",
    "server-status", "server-info",
    ".well-known/security.txt", "security.txt",
    "console", "terminal", "webshell",
    "cgi-bin", "cgi-bin/admin.cgi",
    "login", "signin", "logout", "register", "signup",
    "forgot-password", "reset-password",
    "robots.txt", "sitemap.xml", ".DS_Store",
    "crossdomain.xml", "clientaccesspolicy.xml",
]

HIGH_RISK_PATHS = {
    ".git", ".env", "phpinfo", "shell", "cmd", "exec", "eval",
    "webshell", "backup.sql", "database.sql", "dump.sql",
    ".htpasswd", ".bash_history", ".ssh", "id_rsa",
    "actuator", "web.config", "config.php", "settings.py",
}


# ---- A组：字典分级 -------------------------------------------------
# quick：高价值核心路径（快速摸底 / 递归子目录时使用，控制请求量）
QUICK_WORDLIST = [
    "admin", "admin/login", "login", "api", "api/v1", "swagger-ui.html",
    "openapi.json", ".git/HEAD", ".git/config", ".env", ".env.local",
    "config.php", "web.config", "phpinfo.php", "backup.zip", "backup.sql",
    "db.sql", "uploads", "upload", "files", "logs", "actuator",
    "actuator/env", "actuator/health", "wp-admin", "wp-login.php",
    "phpmyadmin", "adminer.php", "console", "dashboard", "manage",
    "server-status", "robots.txt", ".DS_Store", "debug", "test",
    "graphql", "api-docs", ".htpasswd", "composer.json", "package.json",
]

# deep 额外路径：框架/中间件/备份变体（在 standard 之上叠加）
_DEEP_EXTRA = [
    "admin2", "admincp", "adminpanel/login", "system", "system/login",
    "user/login", "users/login", "auth/login", "oauth/authorize",
    "api/admin", "api/internal", "api/debug", "api/config", "api/users",
    "api/v1/users", "api/v2/users", "internal", "private", "hidden",
    "dev", "development", "staging", "test2", "demo", "sandbox",
    "old-admin", "backup2", "backups", "bak2", "archive", "archives",
    "data", "database", "db", "sql", "dump", "export", "import",
    ".svn/entries", ".hg", ".bzr", ".idea/workspace.xml",
    ".vscode/settings.json", "Dockerfile", "docker-compose.yml",
    "docker-compose.yaml", ".dockerignore", "Jenkinsfile",
    ".github/workflows", "terraform.tfstate", "ansible.cfg",
    "wp-config.php.bak", "wp-config.php.old", "config.php.bak",
    "config.bak", "settings.ini", "application.properties",
    "application.yml", "application.yaml", "bootstrap.yml",
    "nacos", "druid", "druid/index.html", "swagger-resources",
    "v2/api-docs", "v3/api-docs", "knife4j", "doc.html",
    "h2-console", "jmx-console", "web-console", "invoker/JMXInvokerServlet",
    "manager/html", "host-manager/html", "examples", "docs/examples",
    "solr", "solr/admin", "elasticsearch", "kibana", "grafana",
    "prometheus", "metrics2", "healthz", "readyz", "livez",
    "trace", "dump2", "env", "info", "mappings", "beans",
    "install", "install.php", "setup", "setup.php", "upgrade.php",
    "update.php", "migrate", "seed", "fixtures",
]

# deep 扩展名变体：对无扩展名的基础名生成常见后缀组合
_EXT_BASES = ["admin", "config", "backup", "db", "database", "dump",
              "site", "www", "data", "export", "users", "account",
              "settings", "configuration", "index", "default", "home",
              "login", "test", "debug", "info", "phpinfo", "shell"]
_EXTS = [".php", ".asp", ".aspx", ".jsp", ".bak", ".old", ".zip",
         ".tar.gz", ".sql", ".json", ".yaml", ".yml", ".env", ".txt",
         ".log", ".swp", "~"]


def _deep_wordlist():
    out = list(BUILTIN_WORDLIST)
    seen = set(out)
    for w in _DEEP_EXTRA:
        if w not in seen:
            seen.add(w); out.append(w)
    for base in _EXT_BASES:
        for ext in _EXTS:
            w = base + ext
            if w not in seen:
                seen.add(w); out.append(w)
    return out


WORDLIST_TIERS = {
    "quick": QUICK_WORDLIST,
    "standard": BUILTIN_WORDLIST,
    "deep": _deep_wordlist(),
}


def select_wordlist(level="standard", custom=None) -> list:
    """纯函数：按级别选字典，custom 并入并去重保序；未知级别回退 standard。"""
    base = WORDLIST_TIERS.get(str(level or "standard").lower(),
                              BUILTIN_WORDLIST)
    out, seen = [], set()
    for w in list(base) + list(custom or []):
        w = str(w).strip().lstrip("/")
        if w and w not in seen:
            seen.add(w)
            out.append(w)
    return out


def soft404_match(status, body, location, calib) -> bool:
    """纯函数：响应是否命中软 404 校准样本。

    calib: {"statuses": set, "samples": [body...], "locations": set}
    三重判定：重定向落点与校准相同 / 状态相同且正文高度相似 /
    状态相同且长度近似且标题出现在校准样本中。
    """
    if not calib:
        return False
    if location:
        loc_path = urlparse(location).path or location
        if loc_path in (calib.get("locations") or set()):
            return True
    if status not in (calib.get("statuses") or set()):
        return False
    body = body or ""
    for sample in calib.get("samples") or []:
        if body_similarity(body, sample) > 0.88:
            return True
        if len(body) and abs(len(body) - len(sample)) <= max(
                32, int(len(sample) * 0.02)):
            import re as _re
            m = _re.search(r"<title[^>]*>(.*?)</title>", body, _re.I | _re.S)
            title = m.group(1).strip()[:120] if m else ""
            if title and title.lower() in normalize_body(sample):
                return True
    return False


class DirBuster(BaseScanner):
    name = "dirbust"
    passive = False   # 会对大量路径发起请求

    def __init__(self, ctx):
        super().__init__(ctx)
        self.level = str(getattr(self.config, "dirbust_level", "standard")
                         or "standard").lower()
        self.wordlist = self._load_wordlist(self.config.wordlist_file)
        self._soft404_len = None
        self._calib = None
        self._found_dirs = []
        self._dirs_lock = threading.Lock()
        self._checked = 0
        self._checked_lock = threading.Lock()

    def _load_wordlist(self, path):
        # 字典统一走 utils.dict_manager：规范化（拒绝对 URL/穿越段）、
        # 去重保序；未给 wordlist 时尝试 dict_dir/dirs.txt
        #（python -m utils.dict_manager init 的产物）。
        if not path:
            dict_dir = getattr(self.config, "dict_dir", None)
            if dict_dir:
                candidate = os.path.join(dict_dir, "dirs.txt")
                if os.path.exists(candidate):
                    path = candidate
        custom = []
        if path and os.path.exists(path):
            from utils.dict_manager import load_dict
            custom = load_dict(path, "dirs")
            log("OK", f"加载自定义字典: {len(custom)} 条")
        return select_wordlist(self.level, custom)

    # ---- 软 404 校准 ------------------------------------------------
    def calibrate(self, base_path=""):
        """多样本校准某目录下的软 404：随机目录/文件/JSON 三类探针。

        返回 calib dict 或 None（不存在路径返回真 404，无软 404）。
        根目录校准同时触发框架级 calibrate_soft404 供其它模块共享。
        """
        if getattr(self.config, "passive", False):
            return None
        if not base_path:
            self.calibrate_soft404()
        rnd = lambda: "".join(random.choice(string.ascii_lowercase)
                              for _ in range(12))
        probes = [f"wvs404_{rnd()}", f"wvs404_{rnd()}.php",
                  f"wvs404_{rnd()}.json"]
        statuses, samples, locations = set(), [], set()
        for probe in probes:
            path = f"{base_path}/{probe}" if base_path else probe
            r = self.get(self.url(path), allow_redirects=False)
            if r is None:
                continue
            statuses.add(r.status_code)
            samples.append((r.text or "")[:4000])
            loc = r.headers.get("Location") or r.headers.get("location")
            if loc:
                locations.add(urlparse(loc).path or loc)
        # 只有不存在路径返回 2xx/3xx（而非真 404）才构成软 404 场景。
        # 全站 403/500 兜底不建校准：403 本身是「路径存在受限」信号，
        # 用同文案校准会把真实受限路径一并过滤掉。
        if any(200 <= st < 400 for st in statuses):
            calib = {"statuses": statuses, "samples": samples,
                     "locations": locations}
            if not base_path:
                self._calib = calib
                log("INFO", f"软 404 校准：不存在路径返回 {sorted(statuses)}，"
                            "启用相似度+落点过滤")
            return calib
        return None

    def _is_soft404(self, r, calib):
        loc = r.headers.get("Location") or r.headers.get("location") or ""
        if soft404_match(r.status_code, r.text or "", loc, calib):
            return True
        # 框架级校准兜底（根目录）
        return calib is self._calib and self.is_soft404(r)

    # ---- 主流程 ------------------------------------------------------
    def run(self):
        if getattr(self.config, "passive", False):
            log("SKIP", "被动模式：跳过目录枚举")
            return
        depth_total = int(getattr(self.config, "dirbust_depth", 2) or 2)
        max_requests = int(
            getattr(self.config, "dirbust_max_requests", 1500) or 1500)
        log("INFO", f"目录枚举（{self.level} 字典 {len(self.wordlist)} 条，"
                    f"{self.threads} 线程，深度 {depth_total}，"
                    f"上限 {max_requests} 请求）...")
        calib = self.calibrate()
        found = self.map(lambda p: self._check(p, calib), self.wordlist)
        visited_dirs = set()
        # BFS 递归：只跟进确认存在的目录，quick 字典 + 单独校准
        for _level in range(2, depth_total + 1):
            with self._dirs_lock:
                dirs = [d for d in self._found_dirs if d not in visited_dirs]
            if not dirs or self._checked >= max_requests:
                break
            for d in dirs[:20]:            # 每层最多跟进 20 个目录
                visited_dirs.add(d)
                if self._checked >= max_requests:
                    log("WARN", f"已达目录枚举请求上限 {max_requests}，停止递归")
                    break
                sub_calib = self.calibrate(d)
                sub_words = [f"{d}/{w}" for w in QUICK_WORDLIST]
                found += self.map(
                    lambda p, c=sub_calib: self._check(p, c), sub_words)
        log("OK", f"目录枚举完成，发现 {len(found)} 个可访问路径"
                  f"（共探测 {self._checked} 条）")

    def _check(self, path, calib=None):
        with self._checked_lock:
            self._checked += 1
        url = self.url(path)
        r = self.get(url, allow_redirects=False)
        if r is None:
            return None
        if calib is None:
            calib = self._calib

        code = r.status_code
        loc = r.headers.get("Location") or r.headers.get("location") or ""
        if code in (301, 302, 307, 308) and self._is_soft404(r, calib):
            return None                    # 兜底重定向（回首页/登录页）
        if code == 200:
            if self._is_soft404(r, calib):
                return None
            is_high = any(h in path.lower() for h in HIGH_RISK_PATHS)
            severity = "HIGH" if is_high else "MEDIUM"
            label, confidence = "可访问", "确认"
        elif code in (301, 302, 307, 308):
            severity, label, confidence = "LOW", "重定向", "疑似"
        elif code in (401, 403):
            # 路径真实存在，只是被访问控制挡住
            severity, label, confidence = "LOW", "存在但受限", "确认"
        elif code == 500:
            # 500 常意味着「路径被应用处理了」，是弱存在信号
            severity, label, confidence = "LOW", "500 异常", "疑似"
        else:
            return None

        # 目录判定（供递归）：无扩展名且 200/403，或重定向到自身加 /
        last = path.rstrip("/").rsplit("/", 1)[-1]
        is_dir = ("." not in last and code in (200, 401, 403)) or (
            code in (301, 302, 307, 308)
            and (urlparse(loc).path or "").rstrip("/") == "/" + path.strip("/"))
        if is_dir:
            with self._dirs_lock:
                if path.strip("/") not in self._found_dirs:
                    self._found_dirs.append(path.strip("/"))

        icon = "VULN" if severity == "HIGH" else "WARN"
        color = Colors.RED if severity == "HIGH" else Colors.YELLOW
        log(icon, f"[{code} {label}] {color}{url}{Colors.RESET}")
        self.add("目录枚举", severity, f"[{code}] {label}: {path}",
                 url=url, confidence=confidence)
        return url
