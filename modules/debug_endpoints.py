"""
调试/运维端点暴露检测（扩面版，只读 GET + 严格签名）

与 modules/sourcecode.py 的 DebugEndpointScanner（/debug、
Werkzeug console、pprof、Actuator shutdown 等）互补，本模块
补另一批常见面：Spring Actuator 只读端点、Prometheus /metrics、
phpinfo、Apache server-status、Django/Yii/Laravel 调试工具、
Druid 监控、H2 console、ELMAH 等。全部匿名会话探测、只读
GET、签名命中才报、软 404 过滤；不调用任何写/关机类端点。
passive 模式下 probe_get 框架拦截，不发猜路径请求。
Author: 火柴 | GitHub: huocai250
"""
from core.categories import Category
from core.colors import log
from core.scanner import BaseScanner

# (路径, 签名词组[任一命中], 等级, 说明)
CHECKS = [
    ("/actuator/env", ['"propertySources"', '"activeProfiles"'], "HIGH",
     "Spring Actuator env（环境变量/配置泄露）"),
    ("/actuator/configprops", ['"contexts"', '"beans"'], "HIGH",
     "Spring Actuator configprops（配置泄露）"),
    ("/actuator/mappings", ['"dispatcherServlets"', '"handler"'], "MEDIUM",
     "Spring Actuator mappings（全部路由泄露）"),
    ("/actuator/metrics", ['"names"', "jvm.memory"], "MEDIUM",
     "Spring Actuator metrics"),
    ("/actuator/health", ['"status":"UP"', '"status": "UP"', '"components"'],
     "LOW", "Spring Actuator health"),
    ("/actuator/info", ['"build"', '"git"'], "LOW", "Spring Actuator info"),
    ("/metrics", ["# HELP", "# TYPE", "process_cpu_seconds_total"], "MEDIUM",
     "Prometheus metrics（运行指标泄露）"),
    ("/phpinfo.php", ["phpinfo()", "PHP Version"], "HIGH", "phpinfo 页面"),
    ("/info.php", ["phpinfo()", "PHP Version"], "HIGH", "phpinfo 页面"),
    ("/server-status", ["Apache Server Status", "Server uptime"], "MEDIUM",
     "Apache server-status"),
    ("/server-info", ["Apache Server Information"], "MEDIUM",
     "Apache server-info"),
    ("/_profiler", ["Symfony Profiler", "sf-toolbar"], "HIGH",
     "Symfony Web Profiler"),
    ("/telescope", ["Laravel Telescope"], "HIGH", "Laravel Telescope"),
    ("/horizon", ["Laravel Horizon"], "MEDIUM", "Laravel Horizon"),
    ("/debug/default/view", ["Yii Debugger", "yii-debug"], "HIGH",
     "Yii 调试工具栏"),
    ("/druid/index.html", ["Druid Stat Index", "druid"], "HIGH",
     "Druid 监控控制台"),
    ("/h2-console", ["H2 Console", "h2database"], "HIGH", "H2 数据库控制台"),
    ("/elmah.axd", ["ELMAH", "Error Log"], "MEDIUM", "ELMAH 错误日志"),
    ("/trace.axd", ["Application Trace", "Trace Information"], "MEDIUM",
     "ASP.NET trace"),
    ("/__vite_ping", ["vite"], "LOW", "Vite 开发服务器残留"),
    ("/webpack-dev-server", ["webpack-dev-server"], "LOW",
     "webpack dev server 残留"),
    ("/.well-known/appspecific/com.chrome.devtools.json", ["devtools"],
     "LOW", "Chrome DevTools 调试配置"),
]


def signature_ok(signs, text: str) -> bool:
    """纯函数：正文是否命中任一签名（大小写不敏感）。"""
    low = (text or "").lower()
    return any(s.lower() in low for s in signs)


class DebugEndpointsScanner(BaseScanner):
    name = "debugendpoints"
    passive = True          # 猜路径走 probe_get，被动模式框架拦截

    @classmethod
    def payloads(cls) -> int:
        return len(CHECKS)

    def run(self):
        log("INFO", "调试/运维端点暴露检测（扩面，匿名只读）...")
        self.calibrate_soft404()
        self.map(self._check, CHECKS)

    def _check(self, entry):
        path, signs, sev, desc = entry
        r = self.probe_get(self.url(path), anonymous=True,
                           allow_redirects=False)
        if r is None or r.status_code != 200 or self.is_soft404(r):
            return None
        if not signature_ok(signs, r.text or ""):
            return None
        self.add(Category.DEBUG, sev,
                 f"调试/运维端点未授权暴露: {path}（{desc}；生产环境应"
                 "关闭或加鉴权/IP 白名单）",
                 evidence=f"HTTP 200 {path}，签名命中", url=r.url,
                 confidence="疑似", tag=f"debugextra:{path}")
        log("VULN", f"[调试端点+] {path}")
        return path
