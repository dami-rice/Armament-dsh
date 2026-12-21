# -*- coding: utf-8 -*-
"""tools.py —— 可插拔工具目录（v6.0，借鉴 ARTEX ToolResolve，不照搬）。

工具由外部 agent 执行（Burp MCP/浏览器/Python/xray/nuclei）；框架只登记
“允许哪些工具、怎么用、边界是什么”，不替大脑发包。

`target/tools.json` 可覆盖默认目录：
  {"tools":[{"name":"burp-mcp","kind":"mcp","purpose":"...","boundary":"..."}]}
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import target_paths  # noqa: E402

DEFAULT_TOOLS = [
    {"name": "http", "kind": "builtin", "purpose": "scope/constraints 内读/写/上传/删除/PoC/WAF 变体；经 probe.py/body gate 执行，不设只读限制",
     "boundary": "scope.json 精确 host:port + 速率/预算/配额"},
    {"name": "burp-mcp", "kind": "mcp", "purpose": "人工/大脑控制 Burp 发包与重放（含读写与变体）",
     "boundary": "只对 scope 内 host；速率/配额按 scope/constraints"},
    {"name": "browser", "kind": "desktop", "purpose": "登录态浏览、交互、录制与测试（可用授权测试账号）",
     "boundary": "scope 内；敏感数据脱敏留证"},
    {"name": "python", "kind": "script", "purpose": "本地解析/复算/证据处理，也可构造授权内 PoC/利用代码",
     "boundary": "scope 内；证据链走 probe.py"},
    {"name": "xray", "kind": "scanner", "purpose": "主动/被动漏洞扫描与利用验证",
     "boundary": "scope 内；速率/配额按 scope/constraints"},
    {"name": "nuclei", "kind": "scanner", "purpose": "模板化检测与授权 PoC 验证",
     "boundary": "scope 内；速率/配额按 scope/constraints"},
]


def _path(target):
    return Path(target_paths.target_dir(target)) / "tools.json"


def _defaults():
    rows = [dict(x) for x in DEFAULT_TOOLS]
    # v7.0 第四部分：skill 脚本也是可用工具（只登记，不替 agent 执行）。
    try:
        import skill_registry
        rows.extend(skill_registry.tool_entries())
    except Exception:
        pass
    seen, out = set(), []
    for row in rows:
        name = row.get("name")
        if name in seen:
            continue
        seen.add(name)
        out.append(row)
    return out


def load(target):
    p = _path(target)
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            rows = data.get("tools") if isinstance(data, dict) else data
            if isinstance(rows, list) and rows:
                return rows
        except Exception:
            pass
    return _defaults()


def resolve(target, name):
    for t in load(target):
        if t.get("name") == name:
            return t
    raise KeyError("未登记的工具: %s" % name)


def save(target, rows):
    p = _path(target)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"schema": "tools/v1", "tools": rows},
                            ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return p
