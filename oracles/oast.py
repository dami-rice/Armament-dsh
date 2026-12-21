# -*- coding: utf-8 -*-
"""oracles.oast —— v8.4.1 R4（OR-4）：SSRF 的 OAST（带外回连）分支。

只负责“唯一子域 + 交互日志”，不主动扫描、不发起攻击。
scope.oast_provider 是授权前置：未配置时 ssrf 在真实目标上返回 not_applicable，
不生成假候选；配置后也只读记录交互，无交互只能 inconclusive（不得 ruled_out）。

支持三种 provider：
  1. interactsh: {"type":"interactsh","domain":"oast.example", "api_url":..., "token":...}
     生成 <token>.<domain> 唯一子域；api_url 返回 {"interactions":[...]}。
  2. http_log:   {"type":"http_log","domain":"oast.local","api_url":"http://.../poll"}
     GET api_url?token=<token> 取回 JSON 交互列表（本地/自建日志服务）。
  3. log_file:   {"type":"log_file","domain":"oast.local","log_path":"/path/log.jsonl"}
     每行一个 JSON（含 token/subdomain/query/path/ts）；按 token 过滤。
"""
import json
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path


def provider_config(scope):
    raw = (scope or {}).get("oast_provider")
    if not raw:
        return None
    if isinstance(raw, str):
        return {"type": raw}
    if isinstance(raw, dict):
        return dict(raw)
    return None


def configured(scope):
    cfg = provider_config(scope)
    if not cfg:
        return False
    if cfg.get("enabled") is False:
        return False
    return bool(cfg.get("domain") or cfg.get("api_url") or cfg.get("log_path"))


def example_config():
    return {"oast_provider": {
        "type": "interactsh",
        "domain": "<your-oast-domain>",
        "api_url": "https://<provider-api>/poll",
        "token": "<provider-api-key>",
    }}


class OastClient:
    def __init__(self, target, config):
        if target is not None and not isinstance(target, (str, Path)):
            target = getattr(target, "root", target)
        self.target = Path(target) if target is not None else Path(".")
        cfg = dict(config or {})
        self.type = str(cfg.get("type") or "interactsh").lower()
        self.domain = str(cfg.get("domain") or "oast.local").strip(".")
        self.api_url = str(cfg.get("api_url") or "")
        self.api_token = str(cfg.get("token") or "")
        self.log_path = str(cfg.get("log_path") or "")
        self.timeout = float(cfg.get("timeout") or 3.0)
        self.token = cfg.get("token_id") or uuid.uuid4().hex[:12]
        self.subdomain = "%s.%s" % (self.token, self.domain)
        self.scheme = str(cfg.get("scheme") or "http")
        self.created_at = time.strftime("%Y-%m-%dT%H:%M:%S")

    def url(self):
        return "%s://%s/" % (self.scheme, self.subdomain)

    def _match(self, item):
        blob = json.dumps(item, ensure_ascii=False).lower() if isinstance(item, dict) \
            else str(item).lower()
        return self.token.lower() in blob

    def poll(self):
        hits = []
        if self.type == "log_file" or self.log_path:
            p = Path(self.log_path)
            if p.exists():
                for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        obj = json.loads(s)
                    except Exception:
                        obj = {"raw": s}
                    if self._match(obj):
                        hits.append(obj if isinstance(obj, dict) else {"raw": obj})
            return hits
        if self.api_url:
            try:
                q = urllib.parse.urlencode({"token": self.token})
                sep = "&" if "?" in self.api_url else "?"
                req = urllib.request.Request(self.api_url + sep + q, method="GET")
                if self.api_token:
                    req.add_header("Authorization", "Bearer %s" % self.api_token)
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8", "replace") or "{}")
            except Exception:
                return []
            items = data.get("interactions") if isinstance(data, dict) else data
            if not isinstance(items, list):
                items = []
            for it in items:
                if self._match(it):
                    hits.append(it if isinstance(it, dict) else {"raw": it})
            return hits
        return []

    def write_log(self, hits):
        """无论有没有交互都落盘；交互为空也证明查过哪个唯一子域。"""
        import target_paths
        ev_dir = target_paths.evidence_dir(self.target, "oracle")
        ev_dir.mkdir(parents=True, exist_ok=True)
        import evidence_store
        evp = ev_dir / ("oast-%s.json" % self.token)
        payload = {
            "schema": "oracle-oast/v1",
            "provider": self.type,
            "domain": self.domain,
            "token": self.token,
            "subdomain": self.subdomain,
            "url": self.url(),
            "created_at": self.created_at,
            "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "interactions": list(hits or []),
        }
        evidence_store.write_json_file(
            evp, payload, target=self.target, intent_id="",
            role="Oracle", agent="oast")
        try:
            return evp.relative_to(target_paths.target_dir(self.target)).as_posix()
        except Exception:
            return str(evp)


def make_client(target, scope):
    cfg = provider_config(scope)
    if not configured(scope):
        return None
    return OastClient(target, cfg)