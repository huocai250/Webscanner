"""
配置文件加载（scanner.cfg）
Author: 火柴 | GitHub: huocai250

用 INI 格式集中管理默认参数，命令行参数优先级高于配置文件。
示例见项目根目录 scanner.cfg.example。

v12.1 修复：
  - 支持 scanner.cfg.example 里已经写了、但代码不认的 poc_* / templates / scope 等键
  - 类型不合法时给出明确报错（而不是 setattr 一个字符串进 int 字段）
  - 未知键给出告警，避免「写了但静默失效」
  - 列表类字段统一按逗号/空白切分
"""
import configparser

from core.colors import log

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
}

# 数值型字段的合法下限（0 表示不限制/不启用）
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
    low = _MIN_VALUES.get(key)
    if low is not None and val < low:
        raise ValueError(f"配置项 {key} 不能小于 {low}，实际为 {raw!r}")
    return val


def load_config_file(path: str) -> dict:
    """读取 INI 配置，返回可用于覆盖 ScanConfig 的字典。

    读取失败抛 FileNotFoundError；格式/取值错误抛 ValueError。
    """
    parser = configparser.ConfigParser()
    try:
        read = parser.read(path, encoding="utf-8")
    except (configparser.Error, UnicodeDecodeError) as e:
        raise ValueError(f"配置文件解析失败: {e}") from None
    if not read:
        raise FileNotFoundError(f"无法读取配置文件: {path}")

    # 支持 [scanner] 段或 DEFAULT 段
    section = parser["scanner"] if parser.has_section("scanner") else parser["DEFAULT"]

    unknown = [k for k in section.keys() if k.lower() not in _MAP]
    if unknown:
        log("WARN", f"配置文件中有未识别的键（已忽略）: {', '.join(sorted(unknown))}")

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
