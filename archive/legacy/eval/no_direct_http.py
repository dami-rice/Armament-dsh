# -*- coding: utf-8 -*-
"""no_direct_http —— 技能脚本不得绕过 probe.py 自己发包。

背景：probe.py 是全框架唯一发包出口，只有它写 probe-ledger / traffic /
action-trace。skills/*/scripts 里的脚本如果自己 urlopen，请求就不进账本：
预算不扣、min_gap 不限、跨域 302 不拦、证据链断在脚本手里。

本检查只扫 skills/ 下的脚本，不扫主链路（probe.py 自己当然要发包）。

用法：
    python3 eval/no_direct_http.py            # 有人违规则退出码 1
    python3 eval/no_direct_http.py --json     # 机读结果

白名单是"待还债清单"：每重构一个脚本，就从 KNOWN 里删一行。
新增脚本直连网络会立刻 fail，不会静默混进来。
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = next((p for p in Path(__file__).resolve().parents if (p / "runtime_env.py").exists()), Path(__file__).resolve().parents[1])

PATTERNS = [
    (r"urllib\.request\.(urlopen|build_opener|urlretrieve)\s*\(", "urllib.request.send"),
    (r"(?<!probe_gate\.)urlopen\s*\(", "urlopen"),
    (r"http\.client", "http.client"),
    (r"requests\.(get|post|put|patch|delete|Session|request)\s*\(", "requests"),
    (r"socket\.create_connection\s*\(", "socket.create_connection"),
    (r"curl\s+http", "curl"),
]

# 唯一出网 shim 自身可以出现 urllib；它是被审计的实现，不是技能脚本。
SHIM_FILES = {"skills/_shared/probe_gate.py"}

# 已知待还债脚本：只能减，不能加。
KNOWN = set()


def scan():
    hits = []
    for path in sorted((ROOT / "skills").rglob("*")):
        if path.suffix not in (".py", ".sh"):
            continue
        rel = path.relative_to(ROOT).as_posix()
        if rel in SHIM_FILES:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith(("import ", "from ")):
                continue
            for pattern, label in PATTERNS:
                if re.search(pattern, line):
                    hits.append({"file": rel, "line": lineno,
                                 "pattern": label, "text": line.strip()[:120]})
                    break
    return hits


def run():
    hits = scan()
    violations = [h for h in hits if h["file"] not in KNOWN]
    stale = sorted(KNOWN - {h["file"] for h in hits})
    return {
        "schema": "eval-no-direct-http/v1",
        "ok": not violations,
        "scanned_files": len([p for p in (ROOT / "skills").rglob("*")
                              if p.suffix in (".py", ".sh")]),
        "known_debt": sorted(KNOWN),
        "stale_allowlist": stale,
        "direct_http_hits": hits,
        "violations": violations,
    }


def main():
    ap = argparse.ArgumentParser(description="技能脚本直连 HTTP 检查")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    result = run()
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        if result["ok"]:
            print("OK：%d 个已知待还债脚本，无新增直连" % len(result["known_debt"]))
        else:
            print("FAIL：%d 处新增直连" % len(result["violations"]))
            for v in result["violations"]:
                print("  %s:%s  %s" % (v["file"], v["line"], v["pattern"]))
    if result["stale_allowlist"]:
        print("提示：白名单里这些文件已无直连，可以删掉：%s"
              % ", ".join(result["stale_allowlist"]))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
