"""
模块脚手架（v14）

`python main.py --new-module mycheck` 生成 modules/mycheck.py，自带正确的
name/passive/payloads/run 结构与一条可用的最小检测逻辑，并提示还要在哪登记。

v13 加一个模块要手工改 3 处（__init__ 的 import/__all__、engine 的 PLAN、
total_checks 的常量表），漏一处就静默不跑。现在只剩 __init__ 一行 + registry 两行，
脚本会把该做的事直接打印出来。
Author: 火柴 | GitHub: huocai250
"""
import os
import re

TEMPLATE = '''"""
{cn_name}（{name}）
Author: 火柴 | GitHub: huocai250

由 --new-module 生成；把 OPTIONAL: 段落替换成真正的检测逻辑。
"""
from core.categories import Category
from core.scanner import BaseScanner
from core.colors import log


class {cls}(BaseScanner):
    name = "{name}"
    passive = False          # True 表示只读基线响应、不发主动 payload

    @classmethod
    def payloads(cls) -> int:
        """本模块自带的规则/字典条数，计入 --stats 的覆盖面统计。"""
        return len(PROBES)

    def run(self):
        base = self.baseline()
        if base is None:
            log("WARN", "基线请求失败，跳过 {name}")
            return
        hits = [p for p in PROBES if p.lower() in (base.text or "").lower()]
        for hit in hits:
            self.add(Category.MISC, "LOW", f"命中特征: {{hit}}",
                     evidence=f"来自 {{self.target}}", url=self.target,
                     confidence="疑似", tag=f"{safe}:{{hit}}")


PROBES = ["__wvs_probe__"]
'''


def _pascal(name: str) -> str:
    parts = re.split(r"[^0-9a-zA-Z]+", name)
    return "".join(p[:1].upper() + p[1:] for p in parts if p) + "Scanner"


def create_module(name: str, root: str = None) -> str:
    """生成 modules/<name>.py，返回文件路径。"""
    safe = re.sub(r"[^0-9a-z_]", "", name.strip().lower())
    if not safe:
        raise ValueError("模块名只能包含小写字母、数字与下划线")
    root = root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(root, "modules", f"{safe}.py")
    if os.path.exists(path):
        raise ValueError(f"模块已存在: {path}")
    cls = _pascal(safe)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(TEMPLATE.format(name=safe, cls=cls, cn_name=safe, safe=safe))
    return path


def checklist(name: str, cls: str) -> str:
    """生成还需要手工登记的步骤，供 CLI 打印。"""
    return "\n".join([
        f"1) modules/__init__.py ：加一行 from modules.{name} import {cls}，"
        f"并把 \"{cls}\" 加进 __all__",
        f"2) core/registry.py ORDER ：在合适位置插入 \"{name}\"",
        f"3) core/registry.py DISPLAY ：加 \"{name}\": \"中文名\"",
        "4) 跑 python main.py --new-module 之后执行 py -m pytest tests -q 验证",
    ])
