"""
会话级战利品仓库（v13）：跨模块共享凭据、令牌、读取的文件、拿到的 Shell 和端点。

所有模块通过 `self.ctx.store` 写入，扫描结束后可由 `--session-out` 导出为 JSON，
也可在报告「攻击链」小节里看到跨模块的证据串联。
Author: 火柴 | GitHub: huocai250
"""
import json
import threading


class SessionStore:
    """线程安全的战利品容器，内容只增不改，导出时按类型归组。"""

    def __init__(self):
        self._lock = threading.Lock()
        self.creds = []        # {host, service, user, secret, note}
        self.tokens = []       # {url, kind, value, note}
        self.files = []        # {url, path, snippet}
        self.shells = []       # {url, kind, note}
        self.endpoints = []    # {url, kind, note}
        self._seen = set()

    # ---------- 写入 ----------
    def _add(self, bucket, key, item):
        with self._lock:
            if key in self._seen:
                return False
            self._seen.add(key)
            bucket.append(item)
            return True

    def add_cred(self, host, service, user, secret, note=""):
        return self._add(self.creds, ("cred", host, service, user, secret),
                         {"host": host, "service": service, "user": user,
                          "secret": secret, "note": note})

    def add_token(self, url, kind, value, note=""):
        return self._add(self.tokens, ("token", url, kind, value),
                         {"url": url, "kind": kind, "value": value, "note": note})

    def add_file(self, url, path, snippet):
        return self._add(self.files, ("file", url, path),
                         {"url": url, "path": path, "snippet": snippet})

    def add_shell(self, url, kind="webshell", note=""):
        return self._add(self.shells, ("shell", url, kind),
                         {"url": url, "kind": kind, "note": note})

    def add_endpoint(self, url, kind="api", note=""):
        return self._add(self.endpoints, ("ep", url, kind),
                         {"url": url, "kind": kind, "note": note})

    # ---------- 读取 ----------
    def __bool__(self):
        return bool(self.creds or self.tokens or self.files
                    or self.shells or self.endpoints)

    def count(self):
        return {"creds": len(self.creds), "tokens": len(self.tokens),
                "files": len(self.files), "shells": len(self.shells),
                "endpoints": len(self.endpoints)}

    def summary_line(self):
        c = self.count()
        return (f"凭据 {c['creds']} | 令牌 {c['tokens']} | 读取文件 {c['files']} "
                f"| Shell {c['shells']} | 端点 {c['endpoints']}")

    def summary(self, limit=6):
        """逐行摘要，用于终端报告与 HTML 报告的战利品小节。"""
        out = [self.summary_line()]
        for c in self.creds[:limit]:
            out.append(f"凭据: {c['service']} {c['host']} → {c['user']}:{c['secret']}")
        for t in self.tokens[:limit]:
            out.append(f"令牌: {t['kind']} {t['url']} → {str(t['value'])[:60]}…")
        for f in self.files[:limit]:
            out.append(f"读取: {f['path']} @ {f['url']}")
        for s in self.shells[:limit]:
            out.append(f"Shell: {s['kind']} {s['url']}")
        return out

    def to_dict(self):
        with self._lock:
            return {"creds": list(self.creds), "tokens": list(self.tokens),
                    "files": list(self.files), "shells": list(self.shells),
                    "endpoints": list(self.endpoints), "counts": self.count()}

    def save(self, path, redact: bool = False):
        """导出战利品 JSON；redact=True（--redact）时抹凭据/令牌/片段。

        默认原样导出——--session-out 本就是用户要的凭据清单；
        但同时给了 --redact 就不能再把明文写出去。
        """
        data = self.to_dict()
        if redact:
            from core.evidence import redact as _redact
            for cred in data["creds"]:
                cred["secret"] = "***"
            for token in data["tokens"]:
                token["value"] = "***"
            for item in data["files"]:
                item["snippet"] = _redact(str(item.get("snippet") or ""))
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return path
