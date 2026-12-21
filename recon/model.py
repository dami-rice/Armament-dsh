# -*- coding: utf-8 -*-
"""recon.model —— 侦察图数据模型 + 幂等 ID + 原子写 + schema 校验。

ID 规则：sha256(canonical_json)[:16]；同一 URL/method 幂等，重复 ingest 不新增。
写入：原子写 target/recon/<name>.json；写前校验 schema；旧文件留 .<ts>.bak。
"""
import hashlib
import json
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parent.parent

FILES = {
    "assets": ("assets.json", "recon-assets.schema.json", "recon-assets/v1"),
    "endpoints": ("endpoints.json", "recon-endpoints.schema.json", "recon-endpoints/v1"),
    "params": ("params.json", "recon-params.schema.json", "recon-params/v1"),
    "auth_surfaces": ("auth_surfaces.json", "recon-auth.schema.json", "recon-auth/v1"),
    "coverage": ("coverage.json", "recon-coverage.schema.json", "recon-coverage/v1"),
}


def canonical_json(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def make_id(payload):
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()[:16]


def split_url(url):
    """返回 (scheme, host:port, path, query, canonical_no_query)；非法返回 None。"""
    try:
        u = urlsplit(str(url))
    except Exception:
        return None
    if not u.scheme or not u.netloc:
        return None
    scheme = u.scheme.lower()
    host = (u.hostname or "").lower()
    port = u.port or (443 if scheme == "https" else 80)
    endpoint = "%s:%d" % (host, port) if ":" not in host else "[%s]:%d" % (host, port)
    path = u.path or "/"
    canonical = urlunsplit((scheme, endpoint, path, "", ""))
    return scheme, endpoint, path, u.query, canonical


def endpoint_id(url, method):
    parts = split_url(url)
    if not parts:
        return None
    return make_id({"url": parts[4], "method": str(method or "GET").upper()})


def _validate_type(value, t):
    if t == "object":
        return isinstance(value, dict)
    if t == "array":
        return isinstance(value, list)
    if t == "string":
        return isinstance(value, str)
    if t == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if t == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if t == "boolean":
        return isinstance(value, bool)
    if t == "null":
        return value is None
    return True


def validate_schema(obj, schema, path="$"):
    """轻量 JSON Schema 子集校验（type/required/properties/items/const/enum）。

    不引入第三方依赖；schemas/*.schema.json 是契约文档也是运行时校验源。
    """
    errs = []
    if not isinstance(schema, dict):
        return errs
    if "const" in schema and obj != schema["const"]:
        errs.append("%s: 必须是 %r" % (path, schema["const"]))
    if "enum" in schema and obj not in schema["enum"]:
        errs.append("%s: 不在枚举 %r" % (path, schema["enum"]))
    t = schema.get("type")
    if t:
        types = t if isinstance(t, list) else [t]
        if not any(_validate_type(obj, x) for x in types):
            errs.append("%s: 类型应为 %s" % (path, t))
            return errs
    if isinstance(obj, dict):
        for req in schema.get("required") or []:
            if req not in obj:
                errs.append("%s: 缺字段 %s" % (path, req))
        props = schema.get("properties") or {}
        for k, v in obj.items():
            if k in props:
                errs.extend(validate_schema(v, props[k], "%s.%s" % (path, k)))
    if isinstance(obj, list):
        items = schema.get("items")
        if isinstance(items, dict):
            for i, v in enumerate(obj):
                errs.extend(validate_schema(v, items, "%s[%d]" % (path, i)))
        if "minItems" in schema and len(obj) < schema["minItems"]:
            errs.append("%s: 至少 %d 项" % (path, schema["minItems"]))
    return errs


def load_schema(schema_file):
    p = ROOT / "schemas" / schema_file
    return json.loads(p.read_text(encoding="utf-8"))


def atomic_write_json(path, obj, schema_file=None):
    path = Path(path)
    if schema_file:
        errs = validate_schema(obj, load_schema(schema_file))
        if errs:
            raise ValueError("schema 校验失败 %s: %s" % (path.name, "; ".join(errs[:5])))
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
    if path.exists():
        old = path.read_text(encoding="utf-8")
        if old != text:
            ts = datetime.now().strftime("%Y%m%dT%H%M%S%f")
            path.with_name(path.name + ".%s.bak" % ts).write_text(old, encoding="utf-8")
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


class ReconGraph:
    """四份图 + coverage 的内存容器；按 ID 幂等合并。"""

    def __init__(self, target):
        self.target = Path(target)
        self.assets = {}
        self.endpoints = {}
        self.params = {}
        self.auth_surfaces = {}
        self.out_of_scope_refs = []
        self.unknown = []
        self.gaps = []
        self.load_errors = []
        self._load()

    def _load(self):
        for key, (fname, _, _) in FILES.items():
            p = self.target / "recon" / fname
            if not p.exists():
                continue
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except Exception as exc:
                self.load_errors.append({"file": fname, "error": "json: %s" % str(exc)[:120]})
                continue
            if not isinstance(data, dict):
                self.load_errors.append({"file": fname, "error": "not-object"})
                continue
            if key == "coverage":
                self.out_of_scope_refs = data.get("out_of_scope_refs") or []
                self.unknown = data.get("unknown") or []
                self.gaps = data.get("gaps") or []
            else:
                items = data.get("items") or []
                if not isinstance(items, list):
                    self.load_errors.append({"file": fname, "error": "items-not-list"})
                    continue
                for idx, item in enumerate(items):
                    if not isinstance(item, dict):
                        self.load_errors.append({"file": fname, "index": idx,
                                                 "error": "item-not-object"})
                        continue
                    iid = item.get("id")
                    if not iid:
                        # v8.4.6：坏记录（缺 id）不再让 host next/status 崩 KeyError；
                        # 按内容派生稳定 id 继续读，同时记录 load_errors 供修复排查。
                        try:
                            item = dict(item)
                            item["id"] = make_id(item)
                        except Exception as exc:
                            self.load_errors.append({"file": fname, "index": idx,
                                                     "error": "bad-item: %s" % str(exc)[:80]})
                            continue
                        self.load_errors.append({"file": fname, "index": idx,
                                                 "id": item["id"], "error": "missing-id"})
                    getattr(self, key)[item["id"]] = item

    # ---------------- 幂等 add ----------------
    def add_asset(self, label, hosts, kind="web", source="", evidence=None):
        aid = make_id({"label": label, "hosts": sorted(hosts)})
        row = self.assets.get(aid) or {
            "id": aid, "label": label, "hosts": sorted(hosts), "kind": kind,
            "source": source, "evidence": list(evidence or [])}
        row["evidence"] = sorted(set(row["evidence"]) | set(evidence or []))
        self.assets[aid] = row
        return aid

    def asset_for_host(self, host):
        for aid, a in self.assets.items():
            if host in a["hosts"]:
                return aid
        return self.add_asset(host, [host], source="scope.json", evidence=["scope.json"])

    def add_endpoint(self, url, method="GET", status=None, content_type="",
                     source="", evidence=None, tags=None):
        parts = split_url(url)
        if not parts:
            return None
        scheme, host, path, query, canonical = parts
        eid = make_id({"url": canonical, "method": str(method).upper()})
        row = self.endpoints.get(eid)
        if row is None:
            row = {"id": eid, "asset_id": self.asset_for_host(host),
                   "url": str(url), "host": host, "path": path,
                   "method": str(method).upper(), "status": status,
                   "content_type": content_type or "", "source": source,
                   "evidence": list(evidence or []), "tags": list(tags or [])}
        else:
            if status is not None:
                row["status"] = status
            if content_type:
                row["content_type"] = content_type
            row["evidence"] = sorted(set(row["evidence"]) | set(evidence or []))
            row["tags"] = sorted(set(row["tags"]) | set(tags or []))
        self.endpoints[eid] = row
        return eid

    def add_param(self, endpoint_id_, name, location, type_="string", required=False,
                  reflected=False, source="", evidence=None, tags=None,
                  body_format="", body_template="", content_type=""):
        pid = make_id({"endpoint_id": endpoint_id_, "name": name, "location": location})
        row = self.params.get(pid) or {
            "id": pid, "endpoint_id": endpoint_id_, "name": name, "location": location,
            "type": type_, "required": bool(required), "reflected": bool(reflected),
            "source": source, "evidence": list(evidence or []), "tags": list(tags or [])}
        row["required"] = row["required"] or bool(required)
        row["reflected"] = row["reflected"] or bool(reflected)
        row["evidence"] = sorted(set(row["evidence"]) | set(evidence or []))
        row["tags"] = sorted(set(row["tags"]) | set(tags or []))
        # v8.3.1：body 参数必须带编码信息，oracle 才能按 JSON/form 正确重放；
        # body_template 保留请求体骨架，避免把参数拼进 URL。
        old_format = str(row.get("body_format") or "").lower()
        if body_format:
            row["body_format"] = str(body_format).lower()
        if content_type:
            row["content_type"] = str(content_type)
        # 同一端点/参数可能先以 JSON 探测、后以 form 复现；编码变了必须换骨架，
        # 否则 oracle 会拿 JSON 模板配 form Content-Type 重放。
        if body_template and (not row.get("body_template")
                              or (body_format and old_format
                                  and old_format != str(body_format).lower())):
            row["body_template"] = str(body_template)
        self.params[pid] = row
        return pid

    def add_auth_surface(self, asset_id, endpoint_id_, kind, method="GET",
                         fields=None, roles=None, source="", evidence=None):
        sid = make_id({"asset_id": asset_id, "endpoint_id": endpoint_id_,
                       "kind": kind, "method": str(method).upper()})
        row = self.auth_surfaces.get(sid) or {
            "id": sid, "asset_id": asset_id, "endpoint_id": endpoint_id_,
            "kind": kind, "method": str(method).upper(),
            "fields": list(fields or []), "roles": list(roles or []),
            "source": source, "evidence": list(evidence or [])}
        row["fields"] = sorted(set(row["fields"]) | set(fields or []))
        row["evidence"] = sorted(set(row["evidence"]) | set(evidence or []))
        self.auth_surfaces[sid] = row
        return sid

    def remove_endpoint(self, eid):
        """404 观察推翻的候选：连同其 params/auth 一起移出正式图。"""
        self.endpoints.pop(eid, None)
        for pid in [p for p, v in self.params.items() if v["endpoint_id"] == eid]:
            self.params.pop(pid, None)
        for sid in [s for s, v in self.auth_surfaces.items() if v["endpoint_id"] == eid]:
            self.auth_surfaces.pop(sid, None)

    def add_out_of_scope(self, ref, source, reason="out_of_scope"):
        key = (str(ref), str(source))
        if not any((x.get("ref"), x.get("source")) == key for x in self.out_of_scope_refs):
            self.out_of_scope_refs.append({"ref": str(ref), "source": str(source),
                                           "reason": reason})

    def add_unknown(self, kind, ref, source, reason="no_evidence"):
        key = (kind, str(ref), str(source))
        if not any((x.get("kind"), x.get("ref"), x.get("source")) == key for x in self.unknown):
            self.unknown.append({"kind": kind, "ref": str(ref), "source": str(source),
                                 "reason": reason})

    def add_gap(self, reason, next_, evidence="", ref=""):
        gid = make_id({"reason": reason, "ref": ref})
        if not any(g["id"] == gid for g in self.gaps):
            self.gaps.append({"id": gid, "reason": reason, "next": next_,
                              "evidence": evidence, "ref": ref})

    # ---------------- 落盘 ----------------
    def _payload(self, key):
        fname, schema_file, schema_name = FILES[key]
        if key == "coverage":
            return None
        return {"schema": schema_name, "target": self.target.name,
                "items": [getattr(self, key)[i] for i in sorted(getattr(self, key))]}

    def save(self, coverage=None):
        for key, (fname, schema_file, _) in FILES.items():
            if key == "coverage":
                continue
            atomic_write_json(self.target / "recon" / fname, self._payload(key), schema_file)
        if coverage is not None:
            atomic_write_json(self.target / "recon" / "coverage.json", coverage,
                              FILES["coverage"][1])

    def save_coverage(self, coverage):
        atomic_write_json(self.target / "recon" / "coverage.json", coverage,
                          FILES["coverage"][1])