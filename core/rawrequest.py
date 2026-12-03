"""
原始 HTTP 请求导入（v13）：支持直接喂 Burp/浏览器「Copy as raw」抓包。

用法：
    python main.py --input-request req.txt
    python main.py --input-request req.txt --scheme https

请求首行为 `METHOD /path?query HTTP/1.1`，其后为头部；空行之后是 body。
Host 头用于还原目标主机，因此可以省掉位置参数 target。
"""
import re

_REQUEST_LINE = re.compile(r"^([A-Za-z]+)\s+(\S+)\s+HTTP/\d(?:\.\d)?\s*$")
_HEADER_LINE = re.compile(r"^([^:\s]+)\s*:\s*(.*)$")


class RawRequest:
    def __init__(self, method, path, headers, body):
        self.method = method
        self.path = path
        self.headers = headers
        self.body = body

    def host(self):
        return self.headers.get("host", "").split(":")[0]

    def url(self, scheme="http"):
        host = self.headers.get("host", "")
        if not host:
            return ""
        return f"{scheme}://{host}{self.path}"

    def cookie_dict(self):
        out = {}
        raw = self.headers.get("cookie", "")
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def clean_headers(self, drop=("host", "content-length", "connection")):
        return {k: v for k, v in self.headers.items() if k not in drop}


def parse_raw_request(text: str) -> RawRequest:
    """解析原始 HTTP 请求；容忍 CRLF/LF 混用与头部大小写差异。"""
    if not text or not text.strip():
        raise ValueError("请求文件为空")
    text = text.replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n")
    head, _, body = text.partition("\n\n")
    lines = head.split("\n")
    if not lines:
        raise ValueError("请求格式无法识别")

    m = _REQUEST_LINE.match(lines[0].strip())
    if not m:
        raise ValueError(f"首行不是合法的请求行: {lines[0]!r}")
    method, path = m.group(1).upper(), m.group(2)

    headers = {}
    for line in lines[1:]:
        if not line.strip():
            continue
        hm = _HEADER_LINE.match(line)
        if hm:
            headers[hm.group(1).strip().lower()] = hm.group(2).strip()
        elif line.startswith((" ", "\t")) and headers:
            # 头部折行
            last = list(headers)[-1]
            headers[last] += " " + line.strip()

    if "host" not in headers:
        raise ValueError("请求缺少 Host 头，无法确定目标")

    return RawRequest(method, path, headers, body)


def load_raw_request(path: str, scheme: str = "http") -> dict:
    """读取文件并转换成 build_config 需要的覆盖项。"""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        req = parse_raw_request(f.read())
    return {
        "target": req.url(scheme),
        "headers": req.clean_headers(),
        "cookies": req.cookie_dict(),
        "method": req.method,
        "body": req.body,
    }
