"""
表单登录辅助（v14）

越权扫描需要「两个身份」。让用户手工从浏览器复制两份 Cookie 是最稳的，
但每次都要人肉操作；这里补一个表单登录：给出登录地址 + 表单体模板，
扫描器自己登录、拿 Cookie（或正则从响应里抠 token），写进配置。

  --login-url https://t/login --login-data "username={user}&password={pass}" \
  --login-user alice --login-pass alice123

Body 里可用占位符：{user} {pass} {password}。登录失败不致命，只是没有会话。
Author: 火柴 | GitHub: huocai250
"""
import re

from core.colors import log
from core.scanner import build_session, follow_redirects_scoped


def _fill(template: str, user: str, password: str) -> str:
    out = template
    for key in ("{user}", "{u}", "{username}"):
        out = out.replace(key, user or "")
    for key in ("{pass}", "{p}", "{password}"):
        out = out.replace(key, password or "")
    return out


def apply_login(cfg) -> bool:
    """按 cfg.login_* 登录一次，成功则把会话凭据写回 cfg。返回是否成功。"""
    url = getattr(cfg, "login_url", None)
    if not url:
        return False
    if getattr(cfg, "passive", False):
        log("SKIP", "被动模式不发送登录请求（POST），跳过表单登录")
        return False
    user = getattr(cfg, "login_user", None) or ""
    password = getattr(cfg, "login_pass", None) or ""
    body = getattr(cfg, "login_data", None) or "username={user}&password={pass}"
    payload = _fill(body, user, password)

    # 作用域校验：登录地址本身与每一跳重定向都必须在作用域内。
    # 此前直连 session 自动跟随，目标 302 到作用域外主机时
    # 用户名/口令表单体会跟着发过去（307/308 原样重发）。
    if not cfg.in_scope(url):
        log("ERROR", f"登录地址不在作用域内，已拒绝发送凭据: {url}"
                     "（跨主机登录请用 --scope 显式放行该主机）")
        return False
    try:
        session = build_session(cfg)

        def send(method, u, kw):
            return session.request(method, u, **kw)

        resp, _hist, _m, _u, _kw = follow_redirects_scoped(
            send, cfg.in_scope, "POST", url,
            {"data": payload, "timeout": cfg.timeout,
             "verify": cfg.verify_ssl, "allow_redirects": False},
            on_blocked=lambda u: log(
                "WARN", f"登录重定向跳出作用域，未跟随: {u}"))
    except Exception as exc:                      # noqa: BLE001
        log("WARN", f"登录请求失败: {exc}")
        return False

    if resp is None or resp.status_code >= 400:
        log("WARN", f"登录返回 {getattr(resp, 'status_code', '?')}，"
                    "会话未建立（越权扫描将跳过）")
        session.close()
        return False

    for c in session.cookies:
        cfg.cookies[c.name] = c.value

    pattern = getattr(cfg, "login_token_regex", None)
    if pattern:
        m = re.search(pattern, resp.text or "")
        if m:
            token = m.group(1) if m.groups() else m.group(0)
            header = "Authorization"
            value = token if token.lower().startswith("bearer ") else f"Bearer {token}"
            cfg.headers[header] = value
            log("INFO", "已从登录响应提取令牌并写入 Authorization")
        else:
            log("WARN", "登录成功但令牌正则未命中")

    got = len(cfg.cookies) + (1 if "Authorization" in cfg.headers else 0)
    if got:
        log("INFO", f"登录成功，已获得 {got} 份会话凭据")
    session.close()
    return bool(got)
