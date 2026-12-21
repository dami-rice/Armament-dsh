# -*- coding: utf-8 -*-
"""evidence_store —— 证据写入/校验统一层（v8.3.3 R5 / PV-4~PV-6）。

职责：
- 所有证据文本写入前统一过 secretscan.redact_text；
- 证据 JSON 加 producer {intent_id, role, agent, ts, target} 与 sha256；
- verify_json / verify_evidence 校验 producer、target 绑定与内容哈希，
  防跨 target 复制与落盘后替换。

设计取舍：sha256 为「去掉 sha256 字段后的规范化 JSON」的 SHA-256，含 producer，
因此改 producer（换 intent/role/agent/ts/target）同样导致校验失败。
"""
import hashlib
import hmac
import json
import os
import re
import time
from pathlib import Path

import secretscan
import target_paths

PRODUCER_KEYS = ("intent_id", "role", "agent", "ts")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def target_key(target):
    try:
        return Path(target_paths.target_dir(target)).resolve().name
    except Exception:
        return str(target or "")


def sanitize_text(text):
    safe, _findings = secretscan.redact_text(str(text if text is not None else ""))
    return safe


def sanitize_obj(obj):
    """递归对字符串做 secretscan 脱敏；dict 键保持原样。"""
    if isinstance(obj, str):
        return sanitize_text(obj)
    if isinstance(obj, (list, tuple)):
        return [sanitize_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: sanitize_obj(v) for k, v in obj.items()}
    return obj


def make_producer(intent_id="", role="", agent="", ts="", target=None,
                  target_key_=""):
    prod = {
        "intent_id": str(intent_id or ""),
        "role": str(role or ""),
        "agent": str(agent or ""),
        "ts": str(ts or _now()),
    }
    tk = target_key_ or (target_key(target) if target is not None else "")
    if tk:
        prod["target"] = tk
    return prod


def canonical_bytes(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def sha256_obj(obj):
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def seal_json(obj, producer=None, target=None, target_key_="",
              intent_id="", role="", agent="", ts=""):
    """给证据 dict 加 producer + sha256，返回新 dict（不改入参）。"""
    if not isinstance(obj, dict):
        raise ValueError("evidence JSON 必须是 object")
    data = dict(obj)
    data.pop("sha256", None)
    if producer is None:
        producer = make_producer(intent_id=intent_id, role=role, agent=agent,
                                 ts=ts, target=target, target_key_=target_key_)
    else:
        prod = dict(producer)
        for k in PRODUCER_KEYS:
            prod.setdefault(k, "")
        prod.setdefault("ts", _now())
        tk = target_key_ or (target_key(target) if target is not None else "")
        if tk and not prod.get("target"):
            prod["target"] = tk
        producer = prod
    data["producer"] = producer
    data["sha256"] = sha256_obj(data)
    return data


def verify_json(obj, target=None, target_key_=""):
    """校验 producer 必填键、target 绑定与 sha256。失败返回 False。"""
    if not isinstance(obj, dict):
        return False
    prod = obj.get("producer")
    if not isinstance(prod, dict):
        return False
    for k in PRODUCER_KEYS:
        if k not in prod:
            return False
    if not str(prod.get("role") or "").strip():
        return False
    if not str(prod.get("agent") or "").strip():
        return False
    if not str(prod.get("ts") or "").strip():
        return False
    tk = target_key_ or (target_key(target) if target is not None else "")
    if tk and str(prod.get("target") or "") != tk:
        return False
    got = str(obj.get("sha256") or "")
    if not _SHA_RE.match(got):
        return False
    body = {k: v for k, v in obj.items() if k != "sha256"}
    exp = sha256_obj(body)
    return hmac.compare_digest(got, exp)


def write_text_file(path, text, sanitize=True):
    """写证据文本（统一过 secretscan）；返回落盘后的安全文本。"""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    safe = sanitize_text(text) if sanitize else str(text or "")
    tmp = p.with_name("%s.tmp.%d" % (p.name, os.getpid()))
    tmp.write_text(safe, encoding="utf-8", errors="ignore")
    os.replace(tmp, p)
    return safe


def write_json_file(path, obj, target=None, producer=None, target_key_="",
                    intent_id="", role="", agent="", ts="", sanitize=True):
    """脱敏 + seal + 原子写 JSON 证据；返回已落盘 dict。"""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    safe = sanitize_obj(obj) if sanitize else obj
    sealed = seal_json(safe, producer=producer, target=target,
                       target_key_=target_key_, intent_id=intent_id,
                       role=role, agent=agent, ts=ts)
    tmp = p.with_name("%s.tmp.%d" % (p.name, os.getpid()))
    tmp.write_text(json.dumps(sealed, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    os.replace(tmp, p)
    return sealed


def verify_evidence(target, rel):
    """校验 target 内证据引用。

    - 路径必须规范化在 target 内（safe_rel）；
    - 普通文本/二进制证据：存在即可（兼容旧证据，txt 无 JSON 结构）；
    - JSON 证据：必须是 object，带合法 producer+sha256，target 绑定一致。
    """
    try:
        canon = target_paths.safe_rel(target, rel)
    except Exception:
        return False
    if not canon:
        return False
    try:
        p = Path(target_paths.target_dir(target)) / canon
        if not p.is_file():
            return False
        if p.suffix.lower() == ".json":
            try:
                obj = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                return False
            return verify_json(obj, target=target)
        return True
    except Exception:
        return False