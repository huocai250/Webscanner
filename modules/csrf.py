"""
CSRF 检测模块
Author: 火柴 | GitHub: huocai250
v4.0 : 复用爬虫抓取的页面（基线），检测所有 POST 表单
v12.1: 只在表单字段里找 Token

  旧实现把「表单字段 + 整页 HTML」拼在一起搜 `token` 关键字，任意页面只要
  出现 "token"（哪怕是 JS 变量、文档说明、HTML 注释）就判定「有 CSRF 防护」，
  属于系统性假阴性。现在只看该表单自身的 input 名称与值。
"""
import re
from utils.http import extract_forms
from core.scanner import BaseScanner
from core.colors import log


class CSRFScanner(BaseScanner):
    name = "csrf"
    passive = True

    TOKEN_PATTERNS = re.compile(
        r'(csrf|xsrf|nonce|_token|authenticity_token|__requestverificationtoken)',
        re.I)

    def run(self):
        log("INFO", "CSRF 检测...")
        r = self.baseline()
        if r is None:
            return
        forms = extract_forms(r.text, self.target)
        post_forms = [f for f in forms if f["method"] == "POST"]
        if not post_forms:
            log("SKIP", "未发现 POST 表单")
            return
        for i, form in enumerate(post_forms):
            fields = " ".join(form["inputs"].keys())
            has_token = bool(self.TOKEN_PATTERNS.search(fields))
            if has_token:
                log("OK", f"表单 #{i+1} 存在 CSRF Token 字段")
                continue
            log("VULN", f"表单 #{i+1} 缺少 CSRF Token")
            self.add("CSRF", "MEDIUM",
                     f"POST 表单 #{i+1} 的字段中未见 CSRF Token，可能存在 CSRF 漏洞",
                     evidence=f"字段: {fields or '(无隐藏字段)'}",
                     url=form["action"] or self.target,
                     confidence="疑似",
                     tag=f"csrf:{form['action'] or self.target}")
