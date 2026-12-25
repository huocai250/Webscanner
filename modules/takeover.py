"""
子域名接管指纹检测模块（被动）
Author: 火柴 | GitHub: huocai250

检测目标是否指向「未认领的第三方服务」——若某服务的响应含特征性的
「无此站点/存储桶不存在」提示，说明该 CNAME 指向的资源可被攻击者注册接管
（子域名接管）。仅做指纹识别，不执行接管。

判定收紧：接管指纹页本身是错误页（404/403/410），正常站点
200 页面里出现 "project not found" 之类文案（文章/搜索无结果）
不能报 HIGH；泛化文案只在错误状态下才认，专有签名
（NoSuchBucket 等）不限状态。
"""
from core.scanner import BaseScanner
from core.colors import log

# (服务名, 专有签名, 泛化签名) —— 专有签名命中即疑似；泛化签名
# 还须响应是错误状态（未认领服务的应答本质是错误页）
FINGERPRINTS = [
    ("GitHub Pages",
     ["There isn't a GitHub Pages site here",
      "For root URLs (like http://example.com/) you must provide an index"],
     []),
    ("Amazon S3",
     ["NoSuchBucket", "The specified bucket does not exist"], []),
    ("Heroku",
     ["herokucdn.com/error-pages/no-such-app.html"], ["No such app"]),
    ("Bitbucket", [], ["Repository not found"]),
    ("Fastly", ["Fastly error: unknown domain"], []),
    ("Shopify", ["Sorry, this shop is currently unavailable"], []),
    ("Tumblr",
     ["Whatever you were looking for doesn't currently exist at this address"],
     []),
    ("Ghost", ["The thing you were looking for is no longer here"], []),
    ("Surge.sh", [], ["project not found"]),
    ("Zendesk",
     ["Help Center Closed", "this help center no longer exists"], []),
    ("Unbounce", [], ["The requested URL was not found on this server"]),
    ("AWS/ELB", ["<Code>NoSuchBucket</Code>"], []),
    ("Pantheon",
     ["The gods are wise, but do not know of the site which you seek"], []),
    ("Readthedocs",
     ["The link you have followed or the URL that you entered does not exist"],
     []),
]

_ERROR_STATUSES = frozenset({403, 404, 410})


def match_takeover(status: int, body: str):
    """返回命中的服务名或 None（供测试与模块共用）。"""
    body = body or ""
    for service, strong, weak in FINGERPRINTS:
        if any(s in body for s in strong):
            return service
        if status in _ERROR_STATUSES and any(s in body for s in weak):
            return service
    return None


class TakeoverScanner(BaseScanner):
    name = "takeover"
    passive = True

    def run(self):
        log("INFO", "子域名接管指纹检测...")
        r = self.baseline(self.target)
        if r is None:
            return
        service = match_takeover(r.status_code, r.text or "")
        if service:
            log("VULN", f"[子域名接管] 疑似指向未认领的 {service}")
            self.add("配置错误", "HIGH",
                     f"目标疑似指向未认领的 {service} 资源，存在子域名接管风险",
                     evidence=f"HTTP {r.status_code} 命中 {service} 接管指纹",
                     url=r.url, confidence="疑似")
