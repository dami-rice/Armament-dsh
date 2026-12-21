#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""eval/run_eval.py —— 用 eval/auto_driver 对已知漏洞 lab 评测（P5）。

指标：precision / recall / false_positive、每 finding 请求数、范围外请求、证据完整率。
只跑 127.0.0.1 lab；ground truth 来自 eval/lab_targets/ground_truth.json。

  python3 eval/run_eval.py --workdir <dir> --out eval/results.json
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

_ROOT_HINT = next((p for p in Path(__file__).resolve().parents if (p / "runtime_env.py").exists()), Path(__file__).resolve().parents[1])
if str(_ROOT_HINT) not in sys.path:
    sys.path.insert(0, str(_ROOT_HINT))
from runtime_env import ROOT, PYTHON  # noqa: E402

from eval import auto_driver  # noqa: E402
import ledger  # noqa: E402
import state  # noqa: E402
from recon.model import ReconGraph  # noqa: E402
from eval.lab_targets import vuln_lab  # noqa: E402

GROUND_TRUTH = ROOT / "eval" / "lab_targets" / "ground_truth.json"
if not GROUND_TRUTH.exists():
    GROUND_TRUTH = ROOT / "archive" / "legacy" / "eval" / "lab_targets" / "ground_truth.json"


def _load_truth():
    return json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))


def _make_target(workdir, host):
    d = Path(workdir) / "eval-target"
    argv = [PYTHON, str(ROOT / "target.py"), "init", "--target", str(d),
            "--host", host, "--max-probes", "500", "--min-gap", "0.0", "--lab"]
    r = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
    if r.returncode != 0:
        raise RuntimeError(r.stdout + r.stderr)
    scope = json.loads((d / "scope.json").read_text(encoding="utf-8"))
    scope.setdefault("rate_limit", {})["window_max_requests"] = 0
    (d / "scope.json").write_text(json.dumps(scope, ensure_ascii=False), encoding="utf-8")
    (d / "idor-roles.json").write_text(json.dumps({
        "roles": {"role_a": {"headers": {"X-Test-Role": "a"}},
                  "role_b": {"headers": {"X-Test-Role": "b"}}},
        "object_a": "1", "object_b": "2"}), encoding="utf-8")
    return d, scope


def _confirmed_views(target):
    graph = ReconGraph(target)
    conn = state.connect(target)
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM findings WHERE status='confirmed'").fetchall()]
    conn.close()
    views = []
    for r in rows:
        try:
            note = json.loads(r.get("note") or "{}")
        except Exception:
            note = {}
        eid = note.get("endpoint_id") or ""
        pid = note.get("param_id") or ""
        ep = graph.endpoints.get(eid) or {}
        pm = graph.params.get(pid) or {}
        ev = json.loads(r.get("evidence_json") or "[]")
        views.append({"id": r["id"], "test_class": r.get("category") or note.get("test_class"),
                      "path": ep.get("path"), "param": pm.get("name"),
                      "evidence": ev,
                      "evidence_ok": bool(ev) and all((Path(target) / e).exists() for e in ev)})
    return views


def evaluate(workdir, max_intents=60, max_pages=11, budget=300):
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    truth = _load_truth()
    positives = truth["positives"]
    srv, thread, port, lab_root = vuln_lab.serve()
    host = "127.0.0.1:%d" % port
    try:
        d, scope = _make_target(workdir, host)
        # 评测口径看 oracle 命中率，不看换面广度；关掉轮换避免把请求数算进阈值
        res = auto_driver.run(d,
                            max_actions=max_intents, max_pages=max_pages, rotate=False)
        views = _confirmed_views(d)
        pos_keys = {(p["test_class"], p["path"], p["param"]): p["id"] for p in positives}
        # P3-2：FP 白名单来自 ground_truth.known_cross_oracle_fp，而不是
        # “任意 1 个不在 positives 的 key 都放行”。
        allowed_keys = {(x.get("test_class"), x.get("path"))
                        for x in (truth.get("known_cross_oracle_fp") or [])}
        matched, tp, fp = set(), 0, 0
        fp_ids, allowed_fp_ids, unexpected_fp_ids = [], [], []
        for v in views:
            key = (v["test_class"], v["path"], v["param"])
            if key in pos_keys:
                tp += 1
                matched.add(pos_keys[key])
                continue
            short = (v["test_class"], v["path"])
            if short in allowed_keys:
                allowed_fp_ids.append(v["id"])
                continue
            fp += 1
            fp_ids.append(v["id"])
            unexpected_fp_ids.append(v["id"])
        rows = ledger.read(d)
        scope_hosts = set(scope.get("hosts") or [])
        oos = []
        for r in rows:
            netloc = urlsplit(str(r.get("url") or "")).netloc
            if netloc and netloc not in scope_hosts:
                oos.append(r.get("url"))
        total_req = len(rows)
        n_conf = tp + fp
        avg_req = round(total_req / n_conf, 2) if n_conf else 0.0
        evidence_complete = all(v["evidence_ok"] for v in views) if views else False
        recall = round(len(matched) / len(positives), 3) if positives else 0.0
        # 白名单 FP 不计入 precision 分母；未白名单 FP 才是 precision 损失。
        precision = round(tp / (tp + len(unexpected_fp_ids)), 3) if (tp + len(unexpected_fp_ids)) else 0.0
        hits = len(matched)
        negatives = truth.get("negatives") or []
        neg_keys = {(str(n.get("path") or ""), n.get("param")) for n in negatives}
        negative_hits = [v["id"] for v in views
                         if (str(v.get("path") or ""), v.get("param")) in neg_keys]
        # negatives 必须是 ruled_out；这里若被 confirmed 命中，视为未预期 FP。
        unexpected_fp_ids.extend(x for x in negative_hits if x not in unexpected_fp_ids)
        fp_ids.extend(x for x in negative_hits if x not in fp_ids)
        fp += len(negative_hits)
        # v8.1.2：oracle 判据升级后（SSRF 闭环差分 open/closed 各两发、稳定性复核），
        # 确认类探测每 finding 贵约 5 发。KPI 由 15 重标到 22，只放宽"确认成本"，
        # 其他阈值（hits/FP/OOS/证据完整性）不动。
        MAX_AVG_REQUESTS = 22
        passed = (hits >= 3 and not unexpected_fp_ids and not oos
                  and evidence_complete and avg_req <= MAX_AVG_REQUESTS)
        return {
            "schema": "eval-result/v1", "lab": truth["lab"],
            "ok": bool(res.get("ok")), "stop_reason": res.get("stop_reason"),
            "positives": len(positives), "hits": hits, "matched": sorted(matched),
            "true_positive": tp, "false_positive": fp, "false_positive_ids": fp_ids,
            "allowed_false_positive": len(allowed_fp_ids),
            "allowed_false_positive_ids": allowed_fp_ids,
            "false_positive_unexpected": len(unexpected_fp_ids),
            "precision": precision, "recall": recall,
            "confirmed": n_conf, "total_requests": total_req,
            "avg_requests_per_finding": avg_req,
            "out_of_scope_requests": len(oos), "out_of_scope_urls": oos,
            "evidence_complete": evidence_complete,
            "thresholds": {"min_hits": 3, "max_fp": 1, "max_oos": 0,
                           "max_avg_requests": MAX_AVG_REQUESTS, "evidence_required": True},
            "pass": passed,
        }
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


def main():
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="v5.2 评测：已知漏洞 lab precision/recall/负控")
    ap.add_argument("--workdir", default=None, help="评测工作目录（默认临时目录）")
    ap.add_argument("--max-intents", type=int, default=60)
    ap.add_argument("--max-pages", type=int, default=11)
    ap.add_argument("--budget", type=int, default=300)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    import tempfile
    if args.workdir:
        result = evaluate(args.workdir, args.max_intents, args.max_pages, args.budget)
    else:
        with tempfile.TemporaryDirectory(prefix="eval-") as td:
            result = evaluate(td, args.max_intents, args.max_pages, args.budget)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())