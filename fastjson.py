# -*- coding: utf-8 -*-
"""fastjson.py —— 可选 orjson 快速路径，未安装时透明回退标准库 json。

设计约束：
  * 默认行为与 json.dumps / json.loads 保持兼容；
  * 只有显式 ``ensure_ascii=False`` 且参数在 orjson 支持范围内才走快速路径；
  * orjson 不支持的对象/参数（非字符串键、indent=1/4、ensure_ascii=True 等）
    自动回退到标准库，调用方不需要 try/except；
  * 不强制安装任何第三方依赖，核心门禁与证据链仍可在纯标准库环境运行。

可复现安装（可选加速）：
    pip install orjson
"""
from __future__ import annotations

import json as _json
from typing import Any, Optional, Tuple

try:  # pragma: no cover - 取决于运行环境是否安装 orjson
    import orjson as _orjson  # type: ignore
except Exception:  # pragma: no cover - 默认无 orjson
    _orjson = None


def has_orjson() -> bool:
    """当前解释器是否可用 orjson 快速路径。"""
    return _orjson is not None


def _fast_option(sort_keys: bool, indent: Optional[int],
                 separators: Optional[Tuple[str, str]]) -> Optional[int]:
    """返回 orjson option；参数不被 orjson 支持时返回 None（回退标准库）。"""
    if _orjson is None:
        return None
    if indent is None:
        if separators is not None and tuple(separators) != (",", ":"):
            return None
        opt = 0
    elif indent == 2 and separators is None:
        opt = int(getattr(_orjson, "OPT_INDENT_2", 2))
    else:
        return None
    if sort_keys:
        opt |= int(getattr(_orjson, "OPT_SORT_KEYS", 1))
    return opt


def dumps(obj: Any, *, ensure_ascii: bool = True, indent: Optional[int] = None,
          sort_keys: bool = False,
          separators: Optional[Tuple[str, str]] = None,
          default: Any = None, **kwargs: Any) -> str:
    """等价于 json.dumps；参数满足条件且 orjson 可用时走快速路径。"""
    if ensure_ascii is False and not kwargs:
        opt = _fast_option(sort_keys, indent, separators)
        if opt is not None:
            try:
                if default is None:
                    return _orjson.dumps(obj, option=opt).decode("utf-8")
                return _orjson.dumps(obj, option=opt, default=default).decode("utf-8")
            except TypeError:
                # 非字符串键 / 自定义对象等 orjson 限制：透明回退标准库
                pass
    return _json.dumps(obj, ensure_ascii=ensure_ascii, indent=indent,
                       sort_keys=sort_keys, separators=separators,
                       default=default, **kwargs)


def dumps_bytes(obj: Any, *, ensure_ascii: bool = False,
                indent: Optional[int] = None, sort_keys: bool = False,
                separators: Optional[Tuple[str, str]] = None,
                default: Any = None, **kwargs: Any) -> bytes:
    """序列化为 UTF-8 bytes（HTTP/SSE 输出用，少一次 decode/re-encode）。"""
    if ensure_ascii is False and not kwargs:
        opt = _fast_option(sort_keys, indent, separators)
        if opt is not None:
            try:
                if default is None:
                    return _orjson.dumps(obj, option=opt)
                return _orjson.dumps(obj, option=opt, default=default)
            except TypeError:
                pass
    return _json.dumps(obj, ensure_ascii=ensure_ascii, indent=indent,
                       sort_keys=sort_keys, separators=separators,
                       default=default, **kwargs).encode("utf-8")


def loads(s: Any, **kwargs: Any) -> Any:
    """等价于 json.loads；orjson 可用时优先快速路径，失败回退标准库。"""
    if _orjson is not None and not kwargs and isinstance(s, (str, bytes, bytearray)):
        try:
            return _orjson.loads(s)
        except Exception:
            # 保留标准库对 NaN/Infinity 等宽松字面量的兼容
            pass
    return _json.loads(s, **kwargs)