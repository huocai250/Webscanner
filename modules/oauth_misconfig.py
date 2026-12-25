"""
OAuth/OIDC 配置错误深度检测（被动分析 + 只读发现文档核查）

与 modules/cachedeception.py 的 OAuthScanner（端点存在 + redirect_uri
宽松探测）分工：本模块不发任何授权请求，只做两件事——
  1) 被动分析爬虫已发现的授权链接参数：隐式流（response_type=token）、
     缺 state、code 流缺 PKCE、redirect_uri 用 http/通配/开放域名、
     scope 过宽（含 offline_access/admin 等）；
  2) 非被动时只读拉取 /.well-known/openid-configuration，
     核查声明的 grant_types（implicit/password）、PKCE 方法
     （缺失或只支持 plain）、端点是否走 http。
纯检测、无害验证；passive 模式下只做第 1 件（不发新请求）。
Author: 火柴 | GitHub: huocai250
"""
import json
from urllib.parse import parse_qs, urlparse

from core.categories import Category
from core.colors import log
from core.scanner import BaseScanner

_WIDE_SCOPES = {"offline_access", "admin", "administrator", "full_access",
                "write", "delete", "all"}


def analyze_authorize_url(url: str) -> list:
    """纯函数：分析一条授权链接，返回 [(severity, detail), ...]。"""
    out = []
    q = {k: v[0] for k, v in parse_qs(urlparse(url).query).items() if v}
    if not q.get("client_id") and not q.get("response_type"):
        return out
    rt = q.get("response_type", "").lower().split()
    if "token" in rt:
        out.append(("MEDIUM",
                    "OAuth 授权链接使用隐式流 response_type=token"
                    "（令牌经 URL fragment 传递，易经日志/Referer 泄露；"
                    "应改授权码流 + PKCE）"))
    if "code" in rt and not q.get("code_challenge"):
        out.append(("LOW",
                    "OAuth 授权码流链接未带 PKCE code_challenge"
                    "（公开客户端应强制 PKCE 防授权码拦截）"))
    if q.get("code_challenge_method", "").lower() == "plain":
        out.append(("MEDIUM",
                    "OAuth PKCE 使用 plain 方法（code_challenge 等于原文，"
                    "形同虚设，应使用 S256）"))
    if not q.get("state"):
        out.append(("LOW",
                    "OAuth 授权链接缺 state 参数（登录 CSRF 防护缺失或"
                    "由前端动态补齐，请人工确认）"))
    redir = q.get("redirect_uri", "")
    if redir:
        p = urlparse(redir)
        if p.scheme == "http" and p.hostname not in ("localhost", "127.0.0.1"):
            out.append(("MEDIUM",
                        f"OAuth redirect_uri 使用明文 http: {redir[:80]}"
                        "（授权码/令牌可能被中间人截获）"))
        if "*" in redir:
            out.append(("HIGH",
                        f"OAuth redirect_uri 含通配符: {redir[:80]}"
                        "（回调白名单过宽，可致授权码/令牌窃取）"))
    scopes = set(q.get("scope", "").replace(",", " ").split())
    wide = scopes & _WIDE_SCOPES
    if wide:
        out.append(("LOW",
                    f"OAuth scope 含高权限项 {', '.join(sorted(wide))}"
                    "（请确认最小权限，offline_access 会发长效刷新令牌）"))
    return out


def analyze_discovery(doc: dict) -> list:
    """纯函数：分析 OIDC discovery 文档，返回 [(severity, detail), ...]。"""
    out = []
    if not isinstance(doc, dict):
        return out
    grants = {str(g).lower() for g in doc.get("grant_types_supported") or []}
    if "implicit" in grants:
        out.append(("LOW", "OIDC 声明支持 implicit grant（隐式流已不推荐，"
                           "应禁用并改授权码流 + PKCE）"))
    if "password" in grants:
        out.append(("MEDIUM", "OIDC 声明支持 password grant"
                              "（资源所有者密码凭据流，绕过 MFA/同意页，"
                              "应禁用）"))
    pkce = {str(m).lower()
            for m in doc.get("code_challenge_methods_supported") or []}
    if grants & {"authorization_code"} or doc.get("authorization_endpoint"):
        if not pkce:
            out.append(("LOW", "OIDC discovery 未声明 PKCE 方法"
                               "（code_challenge_methods_supported 缺失，"
                               "公开客户端可能无 PKCE 保护）"))
        elif pkce == {"plain"}:
            out.append(("MEDIUM", "OIDC PKCE 只支持 plain 方法"
                                  "（应支持并强制 S256）"))
    for key in ("issuer", "authorization_endpoint", "token_endpoint",
                "jwks_uri", "userinfo_endpoint"):
        val = str(doc.get(key) or "")
        if val.startswith("http://") and urlparse(val).hostname not in (
                "localhost", "127.0.0.1"):
            out.append(("MEDIUM",
                        f"OIDC {key} 使用明文 http: {val[:80]}"))
    auth_methods = {str(m).lower() for m in
                    doc.get("token_endpoint_auth_methods_supported") or []}
    if auth_methods == {"none"}:
        out.append(("LOW", "OIDC token 端点只支持 none 客户端认证"
                           "（机密客户端应使用 client_secret/private_key_jwt）"))
    return out


class OAuthMisconfigScanner(BaseScanner):
    name = "oauthmisconfig"
    passive = True

    DISCOVERY_PATHS = ["/.well-known/openid-configuration",
                       "/.well-known/oauth-authorization-server"]

    @classmethod
    def payloads(cls) -> int:
        return len(cls.DISCOVERY_PATHS) + 6   # 授权链接参数检查项数

    def run(self):
        log("INFO", "OAuth/OIDC 配置错误深度检测（被动分析）...")
        self._analyze_discovered()
        if not getattr(self.config, "passive", False):
            self._check_discovery()

    def _analyze_discovered(self):
        urls = list(getattr(self.ctx, "discovered_urls", []) or [])
        urls += [ip["url"] for ip in getattr(self.ctx, "injection_points", [])]
        seen = set()
        for url in urls:
            for sev, detail in analyze_authorize_url(url):
                if detail in seen:
                    continue
                seen.add(detail)
                self.add(Category.OAUTH, sev, detail,
                         evidence=f"授权链接: {url[:160]}", url=url,
                         confidence="疑似", tag=f"oauthmis:{detail[:40]}")
                log("VULN", f"[OAuth配置] {detail[:60]}")

    def _check_discovery(self):
        for path in self.DISCOVERY_PATHS:
            r = self.probe_get(self.url(path))
            if r is None or r.status_code != 200:
                continue
            try:
                doc = json.loads(r.text or "")
            except ValueError:
                continue
            if not isinstance(doc, dict) or not (
                    doc.get("issuer") or doc.get("authorization_endpoint")):
                continue
            for sev, detail in analyze_discovery(doc):
                self.add(Category.OAUTH, sev, detail,
                         evidence=f"discovery 文档 {path}", url=r.url,
                         confidence="疑似", tag=f"oauthdisc:{detail[:40]}")
                log("VULN", f"[OAuth配置] {detail[:60]}")
            return
