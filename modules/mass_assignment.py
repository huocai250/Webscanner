"""
批量赋值（Mass Assignment）检测（被动表单分析 + 无害回显验证）

两条线，都不真正提权、不改数据：
  1) 被动：扫描已发现表单/注入点参数名，若客户端可控字段里
     直接出现 is_admin/role/balance 等特权字段名，提示服务端
     可能按字段名批量绑定（隐藏字段同样可被篡改）；
  2) 主动（非 passive）：对已发现的 POST/PUT/PATCH API 注入点，
     在原参数外加一个无害未知字段 wvs_mass_probe=<随机标记> 和
     is_admin=false（false 不带来任何权限），若响应 JSON/正文
     把标记原样回显，说明服务端把未知字段也绑定进了模型——
     疑似批量赋值。跳过登录/注册/改密类端点，避免建号与锁号；
     最多测 5 个端点。no-exploit 时只做第 1 条被动分析。
Author: 火柴 | GitHub: huocai250
"""
import secrets

from core.categories import Category
from core.colors import log
from core.scanner import BaseScanner

PRIVILEGED_FIELDS = {"is_admin", "isadmin", "admin", "role", "roles",
                     "is_superuser", "superuser", "balance", "credit",
                     "verified", "is_verified", "permission", "permissions",
                     "privilege", "level", "vip", "is_vip", "owner_id"}
_SKIP_HINTS = ("login", "signin", "register", "signup", "password",
               "reset", "logout", "delete", "remove")


def privileged_params(params) -> list:
    """纯函数：参数名里命中的特权字段（大小写不敏感）。"""
    return sorted({str(p).lower() for p in (params or {})}
                  & PRIVILEGED_FIELDS)


def echo_verdict(marker: str, body: str) -> bool:
    """纯函数：无害标记是否被服务端回显（绑定未知字段的迹象）。"""
    return bool(marker) and marker in (body or "")


class MassAssignmentScanner(BaseScanner):
    name = "massassign"
    passive = True          # 被动分析可跑；主动回显在 run() 内守门

    MAX_ENDPOINTS = 5

    @classmethod
    def payloads(cls) -> int:
        return len(PRIVILEGED_FIELDS)

    def run(self):
        log("INFO", "批量赋值检测（特权字段 + 无害回显验证）...")
        points = list(getattr(self.ctx, "injection_points", []) or [])
        self._passive_forms(points)
        if getattr(self.config, "passive", False):
            return
        if not getattr(self.config, "exploit", True):
            log("INFO", "  no-exploit：跳过主动回显验证，仅被动分析")
            return
        self._echo_probe(points)

    def _passive_forms(self, points):
        seen = set()
        for ip in points:
            hits = privileged_params(ip.get("params"))
            if not hits or ip["url"] in seen:
                continue
            seen.add(ip["url"])
            self.add(Category.AUTHZ, "LOW",
                     f"表单/请求参数含特权字段名 {', '.join(hits)}"
                     "（客户端可控字段若被服务端批量绑定，篡改即可提权/"
                     "改余额；请确认服务端有字段白名单）",
                     evidence=f"{ip.get('method', 'GET')} {ip['url']}",
                     url=ip["url"], confidence="疑似",
                     tag=f"massassign:field:{ip['url']}")
            log("VULN", f"[批量赋值] 特权字段 {hits} @ {ip['url']}")

    def _echo_probe(self, points):
        tested = 0
        for ip in points:
            if tested >= self.MAX_ENDPOINTS:
                break
            method = str(ip.get("method") or "GET").upper()
            url = ip["url"]
            if method not in ("POST", "PUT", "PATCH"):
                continue
            if any(h in url.lower() for h in _SKIP_HINTS):
                continue
            tested += 1
            marker = "wvs_mass_" + secrets.token_hex(6)
            params = dict(ip.get("params") or {})
            params["wvs_mass_probe"] = marker
            params.setdefault("is_admin", "false")   # false：不产生提权
            r = self.request(method, url, data=params, allow_redirects=False)
            if r is not None and echo_verdict(marker, r.text or ""):
                self.add(Category.AUTHZ, "MEDIUM",
                         "疑似批量赋值：提交的未知字段 wvs_mass_probe 被"
                         "服务端绑定并回显（模型可能无字段白名单，"
                         "is_admin/role 等特权字段或可被一并写入；"
                         "本检测只用了无害标记，未做提权验证）",
                         evidence=f"{method} {url} 回显标记 {marker}",
                         url=url, confidence="疑似",
                         tag=f"massassign:echo:{url}")
                log("VULN", f"[批量赋值] 未知字段回显 @ {url}")
