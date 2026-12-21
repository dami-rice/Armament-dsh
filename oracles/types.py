# -*- coding: utf-8 -*-
"""oracles.types —— Verdict / Finding 结构。"""

# v8.4.1 R4：not_applicable 是“前置条件不满足，本次不能测”的显式状态，
# 不是阴性结论（不计入 ruled_out / 覆盖度判据）；其余三态仍是结论层。
VERDICTS = ("confirmed", "ruled_out", "open_proof_gap", "not_applicable")


def verdict(v, reason, confidence=0.0, evidence=None, finding=None, next_=""):
    if v not in VERDICTS:
        raise ValueError("非法 verdict: %s" % v)
    return {"verdict": v, "reason": reason, "confidence": float(confidence),
            "evidence": list(evidence or []), "finding": finding, "next": next_}


def not_applicable(reason, missing=None, config=None, fix="", next_=""):
    """v8.4.1 R4：缺前置时的统一返回；必带缺什么与怎么配。"""
    out = verdict("not_applicable", reason, next_=next_ or fix)
    out["applicable"] = False
    out["missing"] = list(missing or [])
    out["config"] = config if config is not None else {}
    out["fix"] = fix or next_ or ""
    return out


def finding(fid, title, test_class, asset_id, endpoint_id, param_id,
            severity, cwe, evidence, repro, remediation, status="confirmed",
            segments=None):
    return {"id": fid, "title": title, "test_class": test_class,
            "asset_id": asset_id, "endpoint_id": endpoint_id, "param_id": param_id,
            "severity": severity, "cwe": cwe, "evidence": list(evidence or []),
            "repro": repro, "remediation": remediation, "status": status,
            "segments": dict(segments or {})}