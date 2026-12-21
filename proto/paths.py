# -*- coding: utf-8 -*-
"""v9-proto shared helpers：target 路径、原子 JSON、文件锁。"""
import json
import os
import time
import hashlib
from contextlib import contextmanager
from pathlib import Path


def target_dir(target):
    return Path(target).resolve()


def ensure_dir(path):
    Path(path).mkdir(parents=True, exist_ok=True)


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def safe_id(text, prefix="ID-", length=12):
    digest = hashlib.sha1(str(text or "").encode("utf-8")).hexdigest()[:length]
    return prefix + digest


def read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default if default is not None else {}


def write_json(path, data):
    path = Path(path)
    ensure_dir(path.parent)
    tmp = path.with_name(path.name + ".tmp.%d" % os.getpid())
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(str(tmp), str(path))
    return data


def read_jsonl(path):
    rows = []
    p = Path(path)
    if not p.exists():
        return rows
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except Exception:
            continue
    return rows


def append_jsonl(path, row):
    path = Path(path)
    ensure_dir(path.parent)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


@contextmanager
def file_lock(path, timeout=10.0, poll=0.05):
    """O_EXCL 文件锁；Windows/POSIX 都可用的最小实现。"""
    lock = Path(path)
    ensure_dir(lock.parent)
    end = time.time() + max(0.0, float(timeout))
    fd = None
    while True:
        try:
            fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except FileExistsError:
            if time.time() >= end:
                raise TimeoutError("lock timeout: %s" % lock)
            time.sleep(poll)
    try:
        os.write(fd, str(os.getpid()).encode("utf-8"))
        yield
    finally:
        try:
            os.close(fd)
        except Exception:
            pass
        try:
            os.unlink(str(lock))
        except FileNotFoundError:
            pass
        except Exception:
            pass
