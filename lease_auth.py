# -*- coding: utf-8 -*-
"""B1（任务卡 1-6）：租约内存密钥 HMAC 签名与验签（纯标准库）。

安全约束：
- 密钥只存本进程内存（_LEASE_KEY），绝不写环境变量、绝不落盘、绝不写日志。
- 支持 hex 字符串或 bytes 输入；本进程内统一归一为 bytes 参与 HMAC。
- 签名覆盖租约关键字段（state/owner/assignment_id/attempt_id/fencing 哈希/quota/lease_ts 等），
  防 Worker 直接改 graph.jsonl 伪造 running 状态、改 quota 或伪造 token。
"""
from __future__ import annotations

import hashlib
import hmac
import json

_LEASE_KEY = None  # bytes | None

# 纳入关键变更计数与签名的 payload 字段（不含 lease_epoch / lease_sig 自身）
SIGNED_PAYLOAD_KEYS = (
    "assignment_id",
    "attempt_id",
    "fencing_token",
    "quota_probes",
    "lease_ts",
    "lease_ttl",
    "lease_until",
    "assignment_state",
)


class LeaseKeyError(PermissionError):
    """已托管签名租约被无密钥进程修改关键字段，或本进程无密钥无法验签/签名时抛出。"""


def _normalize_key(key):
    if key is None:
        return None
    if isinstance(key, (bytes, bytearray)):
        raw = bytes(key)
        return raw or None
    if isinstance(key, str):
        s = key.strip()
        if not s:
            return None
        try:
            raw = bytes.fromhex(s)
            if raw:
                return raw
        except ValueError:
            pass
        raw = s.encode("utf-8")
        return raw or None
    raise LeaseKeyError("lease_key 类型必须是 bytes 或 hex 字符串")


def set_lease_key(key):
    """设置（或清空，传 None/空串时）本进程租约签名密钥，返回 True。"""
    global _LEASE_KEY
    _LEASE_KEY = _normalize_key(key)
    return True


def clear_lease_key():
    global _LEASE_KEY
    _LEASE_KEY = None
    return True


def get_lease_key():
    return _LEASE_KEY


def get_lease_key_hex():
    return _LEASE_KEY.hex() if _LEASE_KEY else ""


def has_lease_key() -> bool:
    return bool(_LEASE_KEY)


def fencing_token_hash(token) -> str:
    s = str(token or "")
    if not s:
        return ""
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def canonical_lease_fields(node: dict) -> dict:
    """提取纳入 HMAC 的规范字段（不含 lease_sig / fencing_token 明文；含 lease_epoch 防改大 epoch 绕过高水位）。"""
    n = node if isinstance(node, dict) else {}
    pl = n.get("payload") if isinstance(n.get("payload"), dict) else {}
    doc = {
        "id": str(n.get("id") or ""),
        "state": str(n.get("state") or ""),
        "owner": str(n.get("owner") or ""),
        # lease_epoch 必须签名：否则截掉 quarantine 行后手改 running 行的 epoch 到高水位即可复活旧租约
        "lease_epoch": pl.get("lease_epoch", 0),
    }
    for k in SIGNED_PAYLOAD_KEYS:
        if k == "fencing_token":
            # 直接从当前 fencing_token 派生哈希，确保任何明文篡改立即触发 sig_mismatch
            tok = str(pl.get("fencing_token") or "")
            doc["fencing_token_sha256"] = fencing_token_hash(tok)
        elif k in pl:
            doc[k] = pl.get(k)
    return doc


def _canonical_bytes(fields: dict) -> bytes:
    return json.dumps(
        fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    ).encode("utf-8")


def compute_sig(node: dict, key=None) -> str:
    k = _normalize_key(key) if key is not None else _LEASE_KEY
    if not k:
        raise LeaseKeyError("本进程未持有 lease_key，无法计算租约签名")
    return hmac.new(k, _canonical_bytes(canonical_lease_fields(node)), hashlib.sha256).hexdigest()


def sign_lease(node: dict, key=None) -> str:
    """总纲 1-6 合同函数名：等价于 compute_sig（HMAC-SHA256 规范字段签名 hex）。"""
    return compute_sig(node, key=key)


def sign_node_inplace(node: dict) -> dict:
    """对节点 payload 写入 fencing_token_sha256 / lease_sig（原地并返回 node；lease_epoch 由 graph 维护）。"""
    pl = node.setdefault("payload", {})
    pl["fencing_token_sha256"] = fencing_token_hash(pl.get("fencing_token"))
    pl["lease_sig"] = compute_sig(node)
    return node


def verify_lease(node: dict, key=None) -> tuple:
    """校验节点租约签名。

    返回 (ok, reason)：
    - 无 lease_sig → (False, "missing_sig")
    - 本进程无 key → (False, "no_key_in_process")
    - 签名不匹配 → (False, "sig_mismatch")
    - 匹配 → (True, "ok")
    """
    n = node if isinstance(node, dict) else {}
    pl = n.get("payload") if isinstance(n.get("payload"), dict) else {}
    sig = str(pl.get("lease_sig") or "")
    if not sig:
        return False, "missing_sig"
    k = _normalize_key(key) if key is not None else _LEASE_KEY
    if not k:
        return False, "no_key_in_process"
    expected = compute_sig(n, key=k)
    if hmac.compare_digest(sig.lower(), expected.lower()):
        return True, "ok"
    return False, "sig_mismatch"


def critical_fields_changed(old_node: dict, new_node: dict) -> bool:
    """判断租约关键状态是否变化（决定是否递增 lease_epoch 并重新签名）。"""
    o = canonical_lease_fields(old_node)
    n = canonical_lease_fields(new_node)
    # 心跳/续租写入 lease_ts / lease_until 与 lease_epoch 自身不触发 epoch 递增，
    # 但签名仍重算（lease_ts/lease_epoch 均在 canonical_lease_fields 内受 HMAC 保护）。
    o_cmp = {k: v for k, v in o.items() if k not in ("lease_ts", "lease_until", "lease_epoch")}
    n_cmp = {k: v for k, v in n.items() if k not in ("lease_ts", "lease_until", "lease_epoch")}
    return o_cmp != n_cmp
