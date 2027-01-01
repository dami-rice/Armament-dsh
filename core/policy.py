#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""core.policy —— 只做 scope/约束/速率检查，不判断漏洞。

v8.3.0 R8（2026-12-16）：
- 预算改为「每个 intent 的配额」，由 probe 的 _intent_quota_problem 与
  ledger.reserve(intent_id=...) 硬拦；整个渗透测试没有总请求数上限，
  Policy 不再读取旧的 scope.max_probes 作为全局上限，也不再按 action.budget 拒绝。

v7.4.1 原则：
- 没有 scope → 拒绝（scope 是唯一硬边界，越界一律拒绝）；
- HTTP host 不在 scope.hosts → 拒绝（精确 host:port，不做子域推断）；
- 只读方法（GET/HEAD/OPTIONS）在 scope 内自主执行；
- 写方法（POST/PUT/PATCH/DELETE）与 PoC 载荷投递：不再走人工审批卡，
  由 scope/constraints/rate 硬边界控制；
- kill switch 永远优先。
"""
import json
import os
from datetime import datetime, timedelta

import scope_util
from .contracts import PolicyDecision


WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
HTTP_KINDS = {"http", "http_session"}


class Policy:
    def __init__(self, target, allow_write=False, **kwargs):
        self.target = target
        self.scope = target.scope or {}
        self.allow_write = bool(allow_write)
        # 2026-12-16：全局 max_probes 已废除，不再作为 Policy 的硬边界。
        # 保留 max_probes/traffic/remaining 仅作旧字段兼容（恒为 0/None）。
        self.max_probes = 0
        self._traffic_cache = None
        self.kill_switch = bool(self.scope.get("kill_switch")) or (
            os.environ.get("AIPENTEST_KILL_SWITCH", "").strip().lower()
            in {"1", "true", "yes", "on"})
        self.remaining = None

    @property
    def traffic(self):
        """惰性流量计数（任务卡 1-8）：__init__ 零账本读取，首次显式访问才统计一次。"""
        if getattr(self, "_traffic_cache", None) is None:
            self._traffic_cache = int(self._traffic_count() or 0)
        return self._traffic_cache

    @traffic.setter
    def traffic(self, value):
        self._traffic_cache = value

    def _traffic_count(self):
        # P1-4：账本 probe-ledger.jsonl 是唯一预算口径；traffic 仅展示/审计。
        try:
            import ledger
            return len(ledger.read(self.target.root))
        except Exception:
            p = self.target.root / "traffic.jsonl"
            if not p.exists():
                return 0
            return sum(1 for line in p.read_text(encoding="utf-8", errors="ignore").splitlines()
                       if line.strip())

    def _last_http_ts(self):
        p = self.target.root / "action-trace.jsonl"
        if not p.exists():
            return None
        last = None
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                rec = json.loads(line)
                if (rec.get("action") or {}).get("kind") in HTTP_KINDS:
                    last = rec.get("ts")
            except Exception:
                pass
        return last

    def _min_gap(self):
        rate = self.scope.get("rate_limit") or {}
        return float(rate.get("min_interval_seconds")
                     or self.scope.get("min_gap") or 0)

    def _recent_http_count(self):
        """时间窗内的 HTTP 动作数；只读 action-trace，不修改状态。"""
        rate = self.scope.get("rate_limit") or {}
        window = float(rate.get("window_seconds") or 0)
        if window <= 0:
            return 0
        p = self.target.root / "action-trace.jsonl"
        if not p.exists():
            return 0
        cutoff = datetime.now() - timedelta(seconds=window)
        n = 0
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                rec = json.loads(line)
                if (rec.get("action") or {}).get("kind") not in HTTP_KINDS:
                    continue
                ts = datetime.fromisoformat(rec.get("ts"))
                if ts >= cutoff:
                    n += 1
            except Exception:
                pass
        return n

    def _deny(self, code, reason, hint="", status=None):
        d = PolicyDecision(False, reason,
                           self.remaining, code=code, hint=hint,
                           checks=[{"name": code.lower(), "ok": False}])
        if status is not None:
            d.status = int(status)
        return d

    def _strict(self):
        return str((self.scope or {}).get("autonomy_mode") or "auto").lower() == "strict"

    def _lab(self):
        manifest = getattr(self.target, "manifest", None) or {}
        hosts = self.target.hosts or []
        return bool(manifest.get("lab")) and bool(hosts) and all(
            h.split(":")[0].strip("[]") in ("127.0.0.1", "::1", "localhost") for h in hosts)

    def _is_sensitive(self, action):
        params = action.params or {}
        # P0-4：session_class=user_creds 不再绕过敏感判定。取会话也是向目标提交
        # 凭据，必须与写方法同一套边界（scope + 非 lab 的 --allow-write）。
        method = str(params.get("method") or "GET").upper()
        if method in WRITE_METHODS:
            return True
        if str(params.get("test_class") or "").lower() in (
                "write", "upload", "delete", "brute", "dos", "pii", "poc", "state_change"):
            return True
        for flag in ("allow_poc", "poc", "payload", "upload", "delete", "state_change"):
            if params.get(flag):
                return True
        return False

    def _constraint_result(self, action):
        p = self.target.root / "constraints.json"
        if not p.exists():
            return None
        params = dict(getattr(action, "params", {}) or {})
        act = {"kind": getattr(action, "kind", ""),
               "params": params,
               "method": params.get("method") or "GET",
               "description": getattr(action, "description", "")}
        try:
            import constraints as _constraints
            return _constraints.evaluate(self.target.root, act)
        except Exception as exc:                      # 导入/解析失败一律拒
            return {"allowed": False, "code": "CONSTRAINT",
                    "reason": "constraints 评估失败：%s" % exc,
                    "fix": "检查 constraints.json 语法：body.py --target %s constraint lint"
                           % self.target.root}

    def _constraint_deny(self, action):
        """P0-7 / v7.7.0 B3：constraints.json 的 deny/allow 是硬闸门，不是提示词。

        匹配逻辑收在根目录 constraints.py：结构化 kind（method/filename/host/path/
        keyword），老格式纯字符串仍按 keyword 子串处理。
        """
        res = self._constraint_result(action)
        if res is None:
            return None
        if not res.get("allowed"):
            return res.get("reason") or "命中约束"
        return None

    def check(self, action, skip_rate=False):
        # v8.2.1 C-2：顺序固定为 kill switch -> scope host -> host policy
        # -> constraints -> rate。host policy 必须在 constraints 之前，
        # 否则 constraints 被清空/漏生成时，逐请求的路径/方法/角色规则会失效。
        # v8.4.0 P2-3：skip_rate=True 供旁路代理对静态资源/JS 跳过速率预检，
        # 避免浏览器加载页面子资源被 host 级 min_gap 误杀。
        if not isinstance(self.scope, dict):
            return self._deny("SCOPE_INVALID", "scope 不是合法 JSON 对象",
                              "修复 scope.json", status=503)
        if self.scope.get("_missing_scope_file"):
            return self._deny("SCOPE_MISSING", "scope.json 缺失，拒绝出站（fail-closed）",
                              "补齐 scope.json 并确认授权范围", status=503)
        if self.kill_switch:
            return self._deny("KILL_SWITCH", "kill switch 已开启，拒绝所有动作",
                              "关闭 AIPENTEST_KILL_SWITCH / scope.kill_switch 后重试")
        if not self.target.hosts and not (
                scope_util.is_v4_scope(self.scope) and (self.scope.get("endpoints") or [])):
            return self._deny("SCOPE", "scope.hosts 为空，拒绝发包",
                              "在 scope.json 写入精确 host:port")

        _msc = []
        if action.kind in HTTP_KINDS:
            from urllib.parse import urlsplit as _urlsplit
            url = str(action.params.get("url") or "")
            _methods = scope_util.effective_allowed_methods(self.scope)
            _mdefaulted = scope_util.allowed_methods_defaulted(self.scope)
            _msc = ([{"name": "method_scope", "ok": True, "methods_defaulted": True,
                      "reason": "scope 未声明 allowed_methods，已按默认只读收敛"}]
                    if _mdefaulted else [])
            _pviews = scope_util.normalize_path_views(_urlsplit(url).path or "/")
            if not _pviews.get("ok"):
                return self._deny("PATH_INVALID", "请求路径包含控制字符/NUL/非法 UTF-8 编码",
                                  "修正请求路径", status=400)
            _wildcard_scope = scope_util.has_wildcard_scope(self.scope)
            _method = str(action.params.get("method") or "GET").upper()
            if _wildcard_scope:
                # 根域授权：scope/v4 的 subdomains + all_ports 端点统一裁决。
                _v4chk = scope_util.check_url_v4(self.scope, url, _method)
                if not _v4chk.get("allowed"):
                    _code = "METHOD" if _v4chk.get("code") == "METHOD" else "SCOPE"
                    _fix = ("默认只读 GET/HEAD/OPTIONS；写/上传/删除需用户明确授权后扩展 scope.allowed_methods"
                            if _code == "METHOD" else "目标地址必须落在授权根域（含子域）与允许协议内")
                    dec = self._deny(_code, _v4chk.get("reason") or "URL 不在 scope 范围", _fix)
                    if _code == "METHOD" and _mdefaulted:
                        dec.checks = list(dec.checks or []) + [{
                            "name": "method_scope", "ok": False, "methods_defaulted": True,
                            "reason": "scope 未声明 allowed_methods，已按默认只读收敛"}]
                    return dec
            else:
                # P0-3：必须先过 scheme + 默认端口归一，再比 hosts；否则
                # http://host:443 会被当成合法。
                sc = scope_util.scheme_check(self.scope, url)
                if not sc.get("ok"):
                    return self._deny("SCHEME", "scheme/端口校验失败：%s" % sc.get("reason"),
                                      "使用 scope 授权的 scheme 与 host:port")
                host = sc.get("endpoint") or ""
                allowed_eps = set(scope_util.host_keys(self.scope)) | set(self.target.hosts)
                _u = _urlsplit(url)
                _hn = (_u.hostname or "").lower()
                _dp = 443 if str(_u.scheme or "http").lower() == "https" else 80
                _port = _u.port or _dp
                _ep_ok = bool(host) and (host in allowed_eps or (_hn in allowed_eps and _port == _dp))
                if not _ep_ok:
                    return self._deny("SCOPE", "host 不在 scope: %s" % host,
                                      "scope.hosts 必须精确到 host:port，不做子域推断")
                # B2 固定顺序：scope host/scheme 判定先于 allowed_methods 方法判定（越界 host + POST 报 SCOPE）
                if _method not in _methods:
                    dec = self._deny(
                        "METHOD",
                        "方法 %s 不在 scope.allowed_methods（%s）" % (_method, "/".join(_methods)),
                        "默认只读 GET/HEAD/OPTIONS；写/上传/删除需用户明确授权后扩展 scope.allowed_methods"
                        "（重新 init --allow-write 或由 Leader 更新 scope.json）")
                    if _mdefaulted:
                        dec.checks = list(dec.checks or []) + [{
                            "name": "method_scope", "ok": False, "methods_defaulted": True,
                            "reason": "scope 未声明 allowed_methods，已按默认只读收敛"}]
                    return dec
            # C-2：host_policy 运行期三态裁决；unknown 时继续走 constraints。
            try:
                import host_policy
                hp = host_policy.adjudicate(
                    self.scope, url,
                    method=action.params.get("method") or "GET",
                    role=action.params.get("role") or "")
                if hp.get("decision") == "deny":
                    hp_code = str(hp.get("code") or "")
                    dcode = hp_code if hp_code in ("PATH_INVALID", "PATH_TRAVERSAL_DENIED") else "SCOPE_POLICY_DENIED"
                    decision = self._deny(
                        dcode,
                        hp.get("reason") or "host 策略拒绝",
                        "调整 scope.host_policies 或换符合策略的请求",
                        status=(400 if hp_code == "PATH_INVALID" else 403))
                    decision.policy = hp
                    decision.checks = list(decision.checks or []) + [{
                        "name": "host_policy", "ok": False,
                        "code": hp.get("code"), "host": hp.get("host"),
                        "rule": hp.get("rule") or {}}]
                    return decision
            except Exception as exc:
                return self._deny("SCOPE_POLICY_DENIED",
                                  "host 策略评估失败：%s" % exc,
                                  "修 scope.json 的 host_policies")

        cres = self._constraint_result(action)
        if cres is not None and not cres.get("allowed"):
            decision = self._deny(
                "CONSTRAINT", cres.get("reason") or "命中约束",
                cres.get("fix") or "修改 constraints.json（人）或换符合 allow/deny 的动作")
            decision.checks = list(decision.checks or []) + [{
                "name": "constraint", "ok": False,
                "code": cres.get("code"), "rule": cres.get("rule"),
                "fix": cres.get("fix") or ""}]
            return decision

        # v7.4.1：写/敏感动作不再走审批卡片；scope + constraints + 速率
        # 仍是硬边界。这里保留 _is_sensitive 供文档/审计参考，不再据此拒绝。
        # 2026-12-16：预算改由 intent 配额在 ledger.intent_budget /
        # ledger.reserve(intent_id=...) 硬拦；Policy 不再按全局剩余拒绝。

        if action.kind in HTTP_KINDS and not skip_rate:
            rate = self.scope.get("rate_limit") or {}
            window = float(rate.get("window_seconds") or 0)
            limit = int(rate.get("window_max_requests") or 0)
            gap = self._min_gap()
            # v8.1.1 P1：速率预检读 host 级共享状态（跨 target 同一 host 一致）。
            # 这仍是只读预检；权威判定与占坑在 mproxy guard / runtime_http → ratelimit.acquire。
            snap = None
            try:
                import ratelimit
                snap = ratelimit.peek(self.target, action.params.get("url") or "",
                                      window=window)
            except Exception as exc:
                return self._deny("RATE_STATE", "速率预检状态不可用：%s" % str(exc)[:120],
                                  "检查 rate_limit 状态存储", status=503)
            if snap is not None and snap.get("exists"):
                if window > 0 and limit > 0 and int(snap.get("events") or 0) >= limit:
                    return self._deny(
                        "RATE", "时间窗限制：%.0fs 内该 host 的 HTTP 动作已达到 %d 次" % (
                            window, limit), "等待时间窗，禁止并发/爆破")
                age = snap.get("last_age")
                if gap > 0 and age is not None and age < gap:
                    return self._deny(
                        "RATE", "速率限制：距该 host 上次 HTTP 动作 %.2fs，要求 >= %.2fs" % (
                            age, gap), "遵守 min_gap，禁止提高速率")
                return PolicyDecision(True, "allowed", remaining_budget=self.remaining,
                                      code="OK", checks=[{"name": "policy", "ok": True}] + _msc)
            if window > 0 and limit > 0 and self._recent_http_count() >= limit:
                return self._deny(
                    "RATE", "时间窗限制：%.0fs 内 HTTP 动作已达到 %d 次" % (
                        window, limit), "等待时间窗，禁止并发/爆破")
            last = self._last_http_ts()
            if gap > 0 and last:
                try:
                    delta = (datetime.now() - datetime.fromisoformat(last)).total_seconds()
                except Exception:
                    delta = None
                if delta is not None and delta < gap:
                    return self._deny(
                        "RATE", "速率限制：距上次 HTTP 动作 %.2fs，要求 >= %.2fs" % (
                            delta, gap), "遵守 min_gap，禁止提高速率")

        return PolicyDecision(True, "allowed", remaining_budget=self.remaining,
                              code="OK", checks=[{"name": "policy", "ok": True}] + _msc)
