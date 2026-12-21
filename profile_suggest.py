#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""profile_suggest.py —— 从 baseline 生成候选建议（只读，不写 profile）。

每条建议带 type / patterns / expected_signal / why / confidence，
并固定 ``writes_frontier=false``：
建议是给人看的，不能自动变成下一跳。
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import target_paths  # noqa: E402


def load_baseline(target):
    p = target_paths.evidence_dir(target, "baseline") / "baseline.jsonl"
    if not p.exists():
        return []
    rows = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
    return rows


def suggest(target, limit=5):
    rows = [r for r in load_baseline(target) if r.get("status")]
    out = []
    for r in rows:
        status = int(r.get("status") or 0)
        ctype = str(r.get("content_type") or "")
        title = r.get("title") or ""
        verdict = r.get("verdict")
        if status in (401, 403):
            s = {
                "type": "auth-surface",
                "patterns": ["/login", "/api/auth", "/signin"],
                "expected_signal": "登录入口是否返回表单/JSON，是否含默认凭据或缺失锁定",
                "why": "根路径直接 401/403，说明存在认证面；先确认登录入口，不做爆破",
                "confidence": 0.7,
            }
        elif verdict == "login_wall":
            s = {
                "type": "login-surface",
                "patterns": ["/login", "/api/login", "/api/basic/users/login"],
                "expected_signal": "登录端点的 method 与参数形状（先 GET/OPTIONS 基线，再按授权扩表单/凭证/写面）",
                "why": "标题/表单显示是登录墙；先定位登录端点，不提交账号",
                "confidence": 0.75,
            }
        elif "json" in ctype.lower():
            s = {
                "type": "api-surface",
                "patterns": ["/api/health", "/api/version", "/api/status"],
                "expected_signal": "匿名 JSON 元数据；确认 API 前缀与版本，不枚举业务对象",
                "why": "根路径返回 JSON，说明是 API 服务；先取只读元数据",
                "confidence": 0.65,
            }
        elif status == 200 and "html" in ctype.lower():
            s = {
                "type": "static-or-app",
                "patterns": ["/robots.txt", "/sitemap.xml", "/manifest.json"],
                "expected_signal": "静态索引/应用清单；确认是静态站还是 SPA",
                "why": "HTML 首页；先确认是否只是静态页，避免在无入口的面上空转",
                "confidence": 0.45,
            }
        else:
            continue
        s.update({
            "id": "suggest-%d" % (len(out) + 1),
            "based_on": {"url": r.get("url"), "status": status, "title": title},
            "writes_frontier": False,
                    })
        out.append(s)
        if len(out) >= limit:
            break
    return {"schema": "profile-suggest/v1", "target": str(target),
            "suggestions": out, "writes_frontier": False}


def main():
    ap = argparse.ArgumentParser(description="从 baseline 生成候选建议（不写 profile）")
    ap.add_argument("--target", required=True)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    data = suggest(args.target)
    out = Path(args.out) if args.out else Path(args.target) / "profile-suggest.json"
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
