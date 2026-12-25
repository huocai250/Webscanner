"""
API 文档/接口发现模块（被动）
Author: 火柴 | GitHub: huocai250

探测常见的 API 文档与接口描述端点（Swagger/OpenAPI/GraphQL/WSDL/API 版本根），
这些一旦对外暴露会显著扩大攻击面（暴露全部接口、参数、鉴权方式）。
仅做发现，不调用/滥用其中接口。

判定收紧：每端点要求一组强签名同时命中（此前 /graphql 看到
"errors"、/api/ 看到 "\"data\""、/redoc 看到 "redoc" 就报，
SPA 兜底页/普通 JSON 接口全是误报），且软 404（不存在路径也
返回同一兜底页）时不报。
"""
from core.scanner import BaseScanner
from core.colors import log

# (path, 签名组, severity, 说明)：签名组是「或」关系，组内是「且」
API_ENDPOINTS = [
    ("/swagger.json", [('"swagger"', '"paths"'), ('"openapi"', '"paths"')],
     "MEDIUM", "Swagger/OpenAPI 定义"),
    ("/openapi.json", [('"openapi"', '"paths"')], "MEDIUM", "OpenAPI 定义"),
    ("/v2/api-docs", [('"swagger"', '"paths"')], "MEDIUM",
     "Springfox Swagger 文档"),
    ("/v3/api-docs", [('"openapi"', '"paths"')], "MEDIUM", "OpenAPI v3 文档"),
    ("/swagger-ui.html",
     [("swagger-ui", "SwaggerUIBundle"), ("Swagger UI", "swagger-ui.css"),
      ("Swagger UI", "swagger-ui-bundle.js")],
     "LOW", "Swagger UI 页面"),
    ("/swagger/index.html",
     [("swagger-ui", "SwaggerUIBundle"), ("Swagger UI", "swagger-ui.css"),
      ("Swagger UI", "swagger-ui-bundle.js")],
     "LOW", "Swagger UI 页面"),
    ("/api-docs", [('"swagger"', '"paths"'), ('"openapi"', '"paths"'),
                   ("swagger-ui", "SwaggerUIBundle")],
     "LOW", "API 文档"),
    ("/redoc", [("<redoc", "spec-url"), ("Redoc.init",),
                ("redoc", "spec-url")],
     "LOW", "ReDoc API 文档"),
    ("/graphql", [("__schema",), ("Must provide query string",),
                  ("GraphQL", "query")],
     "MEDIUM", "GraphQL 端点"),
    ("/graphiql", [("graphiql", "GraphiQL"), ("GraphiQL", "createGraphiQLFetcher")],
     "MEDIUM", "GraphiQL 交互界面"),
    ("/api/swagger.json", [('"swagger"', '"paths"'),
                           ('"openapi"', '"paths"')],
     "MEDIUM", "Swagger 定义"),
    ("/services?wsdl", [("wsdl:definitions",), ("<definitions", "wsdl")],
     "MEDIUM", "SOAP WSDL"),
    ("/soap?wsdl", [("wsdl:definitions",), ("<definitions", "wsdl")],
     "MEDIUM", "SOAP WSDL"),
    ("/.well-known/openid-configuration",
     [('"issuer"', '"authorization_endpoint"')],
     "INFO", "OpenID 配置"),
]


def _matches(blob: str, sign_groups) -> bool:
    """任一签名组的全部子串都命中才算。"""
    return any(all(sign in blob for sign in group)
               for group in sign_groups)


class APIDocsScanner(BaseScanner):
    name = "apidocs"
    passive = True

    def run(self):
        log("INFO", "API 文档/接口发现...")
        self.calibrate_soft404()    # SPA 兜底页基线（被动模式自动跳过）
        found = self.map(self._check, API_ENDPOINTS)
        if not found:
            log("INFO", "  未发现暴露的 API 文档端点")

    def _check(self, entry):
        path, sign_groups, sev, desc = entry
        r = self.probe_get(self.url(path))
        if r is None or r.status_code != 200:
            return None
        if self.is_soft404(r):
            return None             # 与不存在路径同一兜底页，不是真端点
        blob = (r.text or "")[:20000]
        if _matches(blob, sign_groups):
            log("VULN", f"[API 发现] {desc}: {path}")
            self.add("信息泄露", sev,
                     f"{desc} 暴露: {path}（扩大攻击面，暴露接口/参数/鉴权）",
                     evidence=f"HTTP 200 @ {path}", url=r.url,
                     confidence="确认" if sev != "INFO" else "信息")
            return path
        return None
