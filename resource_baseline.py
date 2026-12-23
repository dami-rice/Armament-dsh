# -*- coding: utf-8 -*-
"""resource_baseline.py —— P1-13 资源基线快照 + 事后 diff。

用途：余额、积分、库存、订单状态这类“测试会改、收尾要复原”的资源，
先拍一张基线，跑完再拍一张；不一致就拦 can-close。

配置文件放在 target 下 `baseline.yaml`：

    schema: baseline/v1
    base_url: http://127.0.0.1:8080
    resources:
      - name: balance
        method: GET
        path: /api/account
        json_path: json.balance
      - name: points
        method: GET
        path: /api/account
        json_path: json.points

`json_path` 复用 fixture 的取值语法（json./body. 前缀、data.items.0.id）。
"""
from __future__ import annotations

import json
import time
from pathlib import Path

try:  # 可选依赖：缺 PyYAML 时仅在读取 baseline.yaml 时给出清晰安装提示
    import yaml as _yaml
except Exception:
    _yaml = None
try:
    from yaml import CSafeLoader as _YamlLoader
except Exception:
    _YamlLoader = getattr(_yaml, "SafeLoader", None) if _yaml is not None else None


def _yaml_load_text(text):
    if _yaml is None:
        raise RuntimeError("缺少 PyYAML 依赖：请执行 `pip install PyYAML`（或 pip install -r requirements.txt）后重试")
    if _YamlLoader is not None:
        return _yaml.load(text, Loader=_YamlLoader)
    return _yaml.safe_load(text)


SCHEMA = "resource-baseline/v1"
SPEC = "baseline.yaml"
OUT = "baseline.json"


def _root(target):
    if isinstance(target, (str, Path)):
        return Path(target)
    return Path(getattr(target, "root", target))


def spec_path(target):
    return _root(target) / SPEC


def out_path(target):
    return _root(target) / OUT


def _load_spec(target):
    p = spec_path(target)
    if not p.exists():
        raise ValueError("没有 %s；先写资源清单（见 resource_baseline.py 文档）" % SPEC)
    data = _yaml_load_text(p.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError("%s 顶层必须是对象" % SPEC)
    resources = data.get("resources") or []
    if not isinstance(resources, list) or not resources:
        raise ValueError("%s 没有 resources" % SPEC)
    return data, resources


def _dig(obj, path):
    cur = obj
    p = str(path or "").strip()
    if p.startswith("$."):
        p = p[2:]
    for prefix in ("json.", "body."):
        if p.startswith(prefix):
            p = p[len(prefix):]
            break
    for part in [x for x in p.replace("[", ".").replace("]", "").split(".") if x]:
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except Exception:
                return None
        else:
            return None
    return cur


def _read_body(target, res):
    rel = res.get("resp") or res.get("body_path") or ""
    if not rel:
        return b""
    try:
        raw = (_root(target) / rel).read_bytes()
    except Exception:
        return b""
    if raw.startswith(b"HTTP "):
        cut = raw.find(b"\r\n\r\n")
        if cut < 0:
            cut = raw.find(b"\n\n")
        if cut >= 0:
            raw = raw[cut + (4 if raw[cut:cut + 4] == b"\r\n\r\n" else 2):]
    return raw


def _base(target, spec, override=""):
    if override:
        return str(override).rstrip("/")
    if spec.get("base_url"):
        return str(spec["base_url"]).rstrip("/")
    try:
        man = json.loads((_root(target) / "target.json").read_text(encoding="utf-8"))
        host = str(man.get("host") or "").strip()
        scheme = str(man.get("scheme") or "https").strip()
        if host:
            return "%s://%s" % (scheme, host)
    except Exception:
        pass
    raise ValueError("无法确定 base_url：在 baseline.yaml 写 base_url")


def _capture_one(target, base, item):
    import runtime_http
    name = str(item.get("name") or "").strip()
    if not name:
        raise ValueError("resource 缺 name")
    method = str(item.get("method") or "GET").upper()
    path = str(item.get("path") or "/")
    url = path if path.startswith(("http://", "https://")) else base + path
    res = runtime_http.do_request(target, url, method=method,
                                  headers=item.get("headers") or None,
                                  body=item.get("body"),
                                  note="baseline:%s" % name,
                                  timeout=float(item.get("timeout") or 15.0),
                                  attribution="manual")
    status = int(res.get("status") or 0)
    expect = item.get("expect_status")
    expect = [200] if expect is None else ([expect] if isinstance(expect, int) else list(expect))
    if status not in [int(x) for x in expect]:
        raise ValueError("%s: 期望状态 %s，实际 %s" % (name, expect, status))
    raw = _read_body(target, res)
    try:
        payload = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        payload = None
    val = _dig(payload, item.get("json_path") or "json.") if payload is not None else None
    if val is None:
        raise ValueError("%s: json_path=%s 取不到值" % (name, item.get("json_path")))
    return name, val


def capture(target, names=None, base_url="", out=""):
    spec, resources = _load_spec(target)
    base = _base(target, spec, base_url)
    wanted = [str(x).strip() for x in (names or []) if str(x).strip()]
    values = {}
    for item in resources:
        name = str((item or {}).get("name") or "").strip()
        if wanted and name not in wanted:
            continue
        n, v = _capture_one(target, base, item or {})
        values[n] = v
    if wanted:
        missing = [x for x in wanted if x not in values]
        if missing:
            raise ValueError("baseline 未定义资源：%s" % ",".join(missing))
    data = {"schema": SCHEMA, "captured_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "base_url": base, "values": values}
    p = Path(out) if out else out_path(target)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"schema": "baseline-capture/v1", "ok": True, "path": str(p),
            "captured_at": data["captured_at"], "values": values}


def diff(target, names=None, base_url=""):
    p = out_path(target)
    if not p.exists():
        raise ValueError("没有 baseline.json；先 baseline capture")
    old = json.loads(p.read_text(encoding="utf-8"))
    spec, resources = _load_spec(target)
    base = _base(target, spec, base_url or old.get("base_url") or "")
    wanted = [str(x).strip() for x in (names or []) if str(x).strip()]
    now = {}
    for item in resources:
        name = str((item or {}).get("name") or "").strip()
        if wanted and name not in wanted:
            continue
        n, v = _capture_one(target, base, item or {})
        now[n] = v
    before = old.get("values") or {}
    changes = []
    for key in sorted(set(before) | set(now)):
        if str(before.get(key)) != str(now.get(key)):
            changes.append({"resource": key, "before": before.get(key), "after": now.get(key)})
    return {"schema": "baseline-diff/v1", "ok": True, "clean": not changes,
            "captured_at": old.get("captured_at"), "values": now, "diff": changes}


def gate(target):
    """can-close 用：没有基线就放行；有基线且不一致就返回阻塞项。"""
    if not out_path(target).exists():
        return None
    try:
        d = diff(target)
    except Exception as exc:              # 基线读不到/接口挂了都不许静默收口
        return {"code": "BASELINE_UNREADABLE", "error": str(exc)}
    if d.get("clean"):
        return None
    return {"code": "BASELINE_DIRTY", "diff": d.get("diff") or [],
            "values": d.get("values") or {}}