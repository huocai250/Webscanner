"""
自定义 YAML 规则扫描器（E22 的执行入口，引擎在 core/yaml_rules.py）

默认加载仓库根 rules/ 下的 *.yaml；配置带 yaml_rules_dir 属性时
（getattr 读取，不改 ScanConfig 也能用）改为加载该目录/文件，
yaml_rules_dir 为空字符串表示禁用。规则语法与安全边界见
core/yaml_rules.py：只读方法、站内路径、被动模式只看基线。
Author: 火柴 | GitHub: huocai250
"""
import os

from core import yaml_rules
from core.colors import log
from core.scanner import BaseScanner


class YamlRulesScanner(BaseScanner):
    name = "yamlrules"
    passive = True          # 被动时引擎只跑基线规则，见 yaml_rules.run_rules

    @classmethod
    def payloads(cls) -> int:
        try:
            rules, _ = yaml_rules.load_rules([yaml_rules.default_rules_dir()])
            return len([r for r in rules if r.get("enabled", True)])
        except Exception:                       # noqa: BLE001
            return 0

    def _rule_paths(self):
        configured = getattr(self.config, "yaml_rules_dir", None)
        if configured is None:
            env = os.environ.get("WVS_YAML_RULES", "").strip()
            return [env] if env else [yaml_rules.default_rules_dir()]
        return [configured] if configured else []

    def run(self):
        paths = self._rule_paths()
        if not paths:
            return
        rules, errors = yaml_rules.load_rules(paths)
        for err in errors:
            log("WARN", f"YAML 规则跳过: {err}")
        enabled = [r for r in rules if r.get("enabled", True)]
        if not enabled:
            log("INFO", "自定义 YAML 规则：无启用规则")
            return
        log("INFO", f"自定义 YAML 规则检测（{len(enabled)} 条）...")
        hits = yaml_rules.run_rules(self, enabled)
        if hits:
            log("VULN", f"[YAML规则] 命中 {hits} 条")
