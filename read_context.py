# -*- coding: utf-8 -*-
"""请求级只读上下文（ReadContext）。

同一次 Dashboard 快照 / host next / can_close 调用里，很多模块会重复读取同一批
只读数据（target 目录、graph.jsonl、gap 上下文、候选计划、覆盖度……）。
本模块提供一个基于 ContextVar 的「一次性」memo：

  * 只在 with read_context.scope(): 内生效，退出即整体丢弃；
  * 不同线程 / 协程的 ContextVar 相互隔离，不共享可变全局缓存；
  * 嵌套 scope() 复用外层上下文，不重复建表；
  * 不在作用域内调用时 get/put/memoize 都是无副作用的直通。

注意：只用于**只读结果**。写操作之后不要在同一 scope 内继续读旧值。
"""
import os
from contextlib import contextmanager
from contextvars import ContextVar

_ACTIVE = ContextVar("apf_read_context", default=None)
_MISSING = object()


def target_key(target):
    """把 str / Path / core.contracts.Target 归一成稳定的缓存键片段。

    用 normcase + abspath 而不是 resolve()：避免为了拼缓存键再触发一次
    Windows 的 _getfinalpathname（这本身就是审计里的热路径）。
    """
    try:
        if isinstance(target, (str, bytes, os.PathLike)):
            raw = os.fspath(target)
        else:
            raw = getattr(target, "root", None)
            if raw is None:
                raw = str(target)
        if isinstance(raw, bytes):
            raw = os.fsdecode(raw)
        return os.path.normcase(os.path.abspath(str(raw)))
    except Exception:
        return str(target)


def active():
    return _ACTIVE.get()


@contextmanager
def scope():
    """进入一次只读上下文；嵌套调用复用外层 scope。"""
    cur = _ACTIVE.get()
    if cur is not None:
        yield cur
        return
    data = {}
    token = _ACTIVE.set(data)
    try:
        yield data
    finally:
        _ACTIVE.reset(token)


def lookup(key):
    data = _ACTIVE.get()
    if data is None:
        return _MISSING
    return data.get(key, _MISSING)


def put(key, value):
    data = _ACTIVE.get()
    if data is not None:
        data[key] = value
    return value


def has(key):
    return lookup(key) is not _MISSING


def memoize(key, fn):
    """有缓存就返回缓存，否则计算一次并在 scope 内保存。"""
    hit = lookup(key)
    if hit is not _MISSING:
        return hit
    value = fn()
    data = _ACTIVE.get()
    if data is not None:
        data[key] = value
    return value


def clear():
    """测试/调试用：清空当前 scope 的条目。"""
    data = _ACTIVE.get()
    if data is not None:
        data.clear()