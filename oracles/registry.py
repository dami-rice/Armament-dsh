# -*- coding: utf-8 -*-
"""oracles.registry —— 测试目录加载 + oracle 注册表。"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CATALOG_PATH = ROOT / "catalog" / "test_catalog.json"

_REGISTRY = {}
_LOADED = False


def register(cls):
    _REGISTRY[cls.test_class] = cls
    return cls


def load_catalog():
    data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    from recon.model import validate_schema, load_schema
    errs = validate_schema(data, load_schema("test-catalog.schema.json"))
    if errs:
        raise ValueError("test_catalog schema 校验失败: %s" % "; ".join(errs[:5]))
    return data


def entry(test_id):
    for t in load_catalog().get("tests") or []:
        if t.get("id") == test_id:
            return t
    return None


def entries_for_class(test_class):
    return [t for t in load_catalog().get("tests") or []
            if t.get("test_class") == test_class]


def get_oracle(test_class):
    _ensure_loaded()
    return _REGISTRY.get(test_class)


def _ensure_loaded():
    # 注意：不能以 `if _REGISTRY: return` 判断——调用方可能先 import 单个 oracle
    # 模块（如 oracles.idor），此时注册表非空但其余类尚未注册；能力矩阵/runner
    # 会误以为只有已导入的类存在 oracle（R4 修复：oracle 4/12 假象）。
    global _LOADED
    if _LOADED:
        return
    from . import sqli, xss, ssrf, idor, traversal, cmdi  # noqa: F401  注册副作用
    _LOADED = True


def classes():
    _ensure_loaded()
    return sorted(_REGISTRY)