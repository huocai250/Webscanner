"""
配置文件加载（scanner.cfg）
Author: 火柴 | GitHub: huocai250

用 INI 格式集中管理默认参数，命令行参数优先级高于配置文件。
示例见项目根目录 scanner.cfg.example。

v12.1 修复：
  - 支持 scanner.cfg.example 里已经写了、但代码不认的 poc_* / templates / scope 等键
  - 类型不合法时给出明确报错（而不是 setattr 一个字符串进 int 字段）
  - 未知键/未知段直接报错停扫，避免「写了但静默失效」
  - interpolation=None：proxy 口令含 % 不再触发插值异常
  - 列表类字段统一按逗号/空白切分
"""
import configparser
import math


# 配置键 -> (类型, ScanConfig 字段名)
_MAP = {
    # 网络
    "timeout": (float, "timeout"),
    "threads": (int, "threads"),
    "retries": (int, "retries"),
    "proxy": (str, "proxy"),
    "user_agent": (str, "user_agent"),
    "verify_ssl": (bool, "verify_ssl"),
    "random_agent": (bool, "random_agent"),
    # 频率
    "delay": (float, "delay"),
    "jitter": (float, "jitter"),
    "rate": (float, "rate"),
    # 爬虫
    "crawl": (bool, "crawl"),
    "max_urls": (int, "max_urls"),
    "max_depth": (int, "max_depth"),
    "max_requests": (int, "max_requests"),
    # 模式 / 作用域
    "passive": (bool, "passive"),
    "scope": ("list", "scope"),
    "canary": (str, "canary"),
    # 字典与目录
    "wordlist": (str, "wordlist_file"),
    "subdomain_wordlist": (str, "subdomain_wordlist"),
    "plugins_dir": (str, "plugins_dir"),
    "templates": (str, "templates_dir"),
    "poc_dirs": ("list", "poc_dirs"),
    # PoC
    "poc_ids": ("list", "poc_ids"),
    "poc_tags": ("list", "poc_tags"),
    "poc_severity": ("list", "poc_severity"),
    "poc_all": (bool, "poc_all"),
    "poc_only": (bool, "poc_only"),
    # 输出
    "json_out": (str, "json_out"),
    "html_out": (str, "html_out"),
    "md_out": (str, "md_out"),
    "csv_out": (str, "csv_out"),
    "log_out": (str, "log_out"),
    "auto_report": (bool, "auto_report"),
    # 模块开关
    "skip": ("set", "skip"),
    # v14（scanner.cfg.example 已列出，此前不认会被当未知键忽略）
    "db_path": (str, "db_path"),
    "sarif_out": (str, "sarif_out"),
    "redact": (bool, "redact"),
    "oob_server": (str, "oob_server"),
    "oob_listen": (str, "oob_listen"),
    "render": (bool, "render"),
    # B 组
    "api_spec_file": (str, "api_spec_file"),
    "api_spec_url": (str, "api_spec_url"),
    "api_param_max": (int, "api_param_max"),
    "dict_dir": (str, "dict_dir"),
    "smuggle_wait": (float, "smuggle_wait"),
    "smuggle_threshold": (float, "smuggle_threshold"),
    # A 组
    "crtsh_enabled": (bool, "crtsh_enabled"),
    "crtsh_timeout": (float, "crtsh_timeout"),
    "subdomain_max_candidates": (int, "subdomain_max_candidates"),
    "recursive_subdomains": (bool, "recursive_subdomains"),
    "recursive_depth": (int, "recursive_depth"),
    "recursive_max_targets": (int, "recursive_max_targets"),
    "port_spec": (str, "port_spec"),
    "dirbust_level": (str, "dirbust_level"),
    "dirbust_depth": (int, "dirbust_depth"),
    "dirbust_max_requests": (int, "dirbust_max_requests"),
    # C 组
    "proxy_pool": ("list", "proxy_pool"),
    "proxy_file": (str, "proxy_file"),
    "proxy_strategy": (str, "proxy_strategy"),
    "proxy_max_failures": (int, "proxy_max_failures"),
    "proxy_cooldown": (float, "proxy_cooldown"),
    "proxy_health_check": (bool, "proxy_health_check"),
    "proxy_health_url": (str, "proxy_health_url"),
    "checkpoint_db": (str, "checkpoint_db"),
    "checkpoint_id": (str, "checkpoint_id"),
    "incremental_db": (str, "incremental_db"),
    "incremental_near": (int, "incremental_near"),
    "fp_db": (str, "fp_db"),
    "no_fp": (bool, "no_fp"),
    # D/E 组
    "report_lang": (str, "report_lang"),
    "lang": (str, "report_lang"),
    "delivery_out": (str, "delivery_out"),
    "burp_import": (str, "burp_import"),
    "burp_export": (str, "burp_export"),
    "webhook_url": (str, "webhook_url"),
    "webhook_channel": (str, "webhook_channel"),
    "monitor_interval": (str, "monitor_interval"),
    "monitor_state": (str, "monitor_state"),
    "monitor_runs": (int, "monitor_runs"),
    "yaml_rules_dir": (str, "yaml_rules_dir"),
}

# 数值型字段的合法范围（与 core.config._NUMERIC_RULES 对齐；
# 0 表示不限制/不启用）。此前只有下限：threads=99999、delay=9999
# 也照单全收；timeout=nan 时比较恒 False，连下限都绕得过。
_MIN_VALUES = {
    "threads": 1,
    "retries": 0,
    "timeout": 0.1,
    "max_urls": 1,
    "max_depth": 0,
    "max_requests": 0,
    "delay": 0.0,
    "jitter": 0.0,
    "rate": 0.0,
    "crtsh_timeout": 0.1,
    "subdomain_max_candidates": 1,
    "recursive_depth": 1,
    "recursive_max_targets": 1,
    "dirbust_depth": 0,
    "dirbust_max_requests": 1,
    "incremental_near": 0,
    "api_param_max": 0,
    "smuggle_wait": 0.0,
    "smuggle_threshold": 0.0,
    "proxy_max_failures": 0,
    "proxy_cooldown": 0.0,
    "monitor_runs": 1,
}
_MAX_VALUES = {
    "retries": 10,
    "timeout": 600.0,
    "max_urls": 1000000,
    "max_depth": 20,
    "max_requests": 10000000,
    "delay": 60.0,
    "jitter": 60.0,
    "rate": 10000.0,
    "crtsh_timeout": 600.0,
    "subdomain_max_candidates": 100000,
    "recursive_depth": 5,
    "recursive_max_targets": 10000,
    "dirbust_depth": 10,
    "dirbust_max_requests": 1000000,
    "incremental_near": 64,
    "api_param_max": 100000,
    "smuggle_wait": 600.0,
    "smuggle_threshold": 600.0,
    "proxy_max_failures": 1000,
    "proxy_cooldown": 86400.0,
    "monitor_runs": 100000,
}

_TRUE = {"1", "true", "yes", "on", "y", "t"}
_FALSE = {"0", "false", "no", "off", "n", "f"}


def _split_list(raw: str) -> list:
    out = []
    for chunk in raw.replace("\n", ",").split(","):
        for item in chunk.split():
            item = item.strip()
            if item:
                out.append(item)
    return out


def _to_bool(key: str, raw: str) -> bool:
    low = raw.strip().lower()
    if low in _TRUE:
        return True
    if low in _FALSE:
        return False
    raise ValueError(f"配置项 {key} 需要布尔值（true/false），实际为 {raw!r}")


def _to_number(key: str, raw: str, typ):
    try:
        val = typ(raw)
    except (TypeError, ValueError):
        name = "整数" if typ is int else "数字"
        raise ValueError(f"配置项 {key} 需要{name}，实际为 {raw!r}") from None
    if isinstance(val, float) and not math.isfinite(val):
        raise ValueError(f"配置项 {key} 不能是非有限数，实际为 {raw!r}")
    low = _MIN_VALUES.get(key)
    if low is not None and val < low:
        raise ValueError(f"配置项 {key} 不能小于 {low}，实际为 {raw!r}")
    high = _MAX_VALUES.get(key)
    if high is not None and val > high:
        raise ValueError(f"配置项 {key} 不能大于 {high}，实际为 {raw!r}")
    return val


def load_config_file(path: str) -> dict:
    """读取 INI 配置，返回可用于覆盖 ScanConfig 的字典。

    读取失败抛 FileNotFoundError；格式/取值错误抛 ValueError。
    """
    # interpolation=None：值原样读取。默认插值会让 proxy 口令里的
    # %（如 http://user:p%40ss@host）触发 InterpolationSyntaxError，
    # 此前被上层吞掉后静默直连——代理本意是隐藏来源，失效必须报错。
    parser = configparser.ConfigParser(interpolation=None)
    try:
        read = parser.read(path, encoding="utf-8")
    except (configparser.Error, UnicodeDecodeError) as e:
        raise ValueError(f"配置文件解析失败: {e}") from None
    if not read:
        raise FileNotFoundError(f"无法读取配置文件: {path}")

    # 支持 [scanner] 段或 DEFAULT 段；其它段名多半是写错，必须报错，
    # 不能静默当空配置用默认值扫（proxy/scope 写错段等于裸奔）。
    extra_sections = [name for name in parser.sections() if name != "scanner"]
    if extra_sections:
        raise ValueError(
            f"配置文件有未识别的段: {', '.join(sorted(extra_sections))}"
            "（只支持 [scanner] 段）")
    section = parser["scanner"] if parser.has_section("scanner") else parser["DEFAULT"]

    unknown = [k for k in section.keys() if k.lower() not in _MAP]
    if unknown:
        raise ValueError(
            f"配置文件中有未识别的键: {', '.join(sorted(unknown))}"
            "（拼写错误会导致该项静默失效，已停止扫描）")

    out = {}
    for key, (typ, field) in _MAP.items():
        if key not in section:
            continue
        raw = section[key].strip()
        if raw == "":
            continue
        if typ is bool:
            out[field] = _to_bool(key, raw)
        elif typ in (int, float):
            out[field] = _to_number(key, raw, typ)
        elif typ == "list":
            out[field] = _split_list(raw)
        elif typ == "set":
            out[field] = {s.lower() for s in _split_list(raw)}
        else:
            out[field] = raw

    return out
