#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent.strategist —— 从“候选列表”推进到“有动作的提案”。

这是 v2.1.1 之后补的 AI 层：RulePlanner 只会挑队首可执行动作，
遇到 source-review 就返回 action=None，loop 只能停。Strategist 的职责是：

- 给 source-review 合成一个 **只读 local 动作**（source_grep），让循环能继续；
- 给 http/http_session/local/gate 透传结构化 action；
- 可选接入 LLM：让模型在 candidates 里选一步，并允许模型提出 local 检索参数；
- 所有输出仍然过 `validate_action`，不允许 shell/命令字段；唯一例外是
  local payload_synthesize 的 `command` 业务参数（只合成、不发送）。

v2.4：
- LLM prompt 固定分 5 块（硬约束 / 候选 / 最近 3 轮 / 最近 3 条 decisions / schema）；
- 硬规则：上一轮 hit=False 且 action_kind=local，禁止同一 candidate + 同 patterns；
- 输出 `pivot_reason` + 可选 `new_candidates`；
- `new_candidates` 只写 target/campaign-proposals.jsonl，任何自动执行器都不存在、
  也不会并入 frontier/下一轮 candidates。
"""
import json
import re
import time
from pathlib import Path

from agent.host import OpenAICompatibleHost
from agent.planner import Proposal, validate_action
from agent import prompt as prompt_mod


STOPWORDS = {
    "source", "review", "open", "proof", "gap", "confirmed", "candidate",
    "node", "evidence", "action", "target", "python", "local",
    "verify", "blocked", "gate", "http", "https", "with", "from", "this",
    "that", "into", "true", "false", "none", "null", "service", "update",
    "class", "method", "request", "response", "string", "boolean", "object",
    "array", "void", "public", "private", "static", "final", "nosuchmethod",
    "exception", "error", "reason", "result", "status", "body", "header",
    "deser", "open_source_gap",
}


class _StubExhausted(Exception):
    pass


def _extract_patterns(candidate):
    """从候选的 id/hypothesis/local_action 中抽可检索的标识符。"""
    texts = [
        str(candidate.get("id") or ""),
        str(candidate.get("hypothesis") or ""),
        str(candidate.get("local_action") or ""),
        str(candidate.get("expected_signal") or ""),
    ]
    tokens = []
    for text in texts:
        for raw in re.findall(r"[A-Za-z][A-Za-z0-9_.$]{3,}", text):
            token = raw.strip("._$")
            low = token.lower()
            if not token or low in STOPWORDS:
                continue
            if low.startswith("review") or low.startswith("source"):
                continue
            if token not in tokens:
                tokens.append(token)
    # 补一些从 node id 拆出来的词，避免只有 camel 名时检索不到
    node_id = str(candidate.get("id") or "").split(":", 1)[-1]
    for raw in re.split(r"[^A-Za-z0-9]+", node_id):
        if len(raw) >= 5 and raw.lower() not in STOPWORDS and raw not in tokens:
            tokens.append(raw)
    # 限制数量；优先保留含大写/下划线的“专有标识”
    tokens.sort(key=lambda t: (0 if any(c.isupper() for c in t) else 1, -len(t)))
    return tokens[:8]


def _local_action_for(candidate):
    patterns = _extract_patterns(candidate)
    if not patterns:
        return None
    params = {
        "task": "source_grep",
        "root": "source-review",
        "patterns": patterns,
        "max_files": 160,
        "max_hits": 40,
    }
    if candidate.get("covers_all_paths"):
        params["covers_all_paths"] = True
    action = {
        "kind": "local",
        "params": params,
        "budget": 0,
        "description": "只读检索 source-review，找入口/调用点/错误语义；不发包",
        "judge": "local",
    }
    return validate_action(action)


def _patterns_of_action(action):
    params = (action or {}).get("params") or {}
    patterns = params.get("patterns")
    return [str(x) for x in patterns] if isinstance(patterns, list) else []


def _last_failed_local(context):
    history = context.get("history") or []
    for rec in reversed(history):
        if rec.get("kind") in ("dry_run", "no_action", "invalid"):
            continue
        return rec
    return {}


def _same_local_retry(context, candidate_id, action):
    if not candidate_id or action.get("kind") != "local":
        return False
    last = _last_failed_local(context)
    if last.get("hit") is not False:
        return False
    if str(last.get("action_kind") or "") != "local" and str(last.get("kind") or "") != "local":
        return False
    if str(last.get("candidate_id") or "") != str(candidate_id):
        return False
    old = last.get("patterns") or []
    new = _patterns_of_action(action)
    return bool(old and new and old == new)


def _load_stub(path):
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data.get("responses") or data.get("rounds") or [data]
    if not isinstance(data, list):
        data = [data]
    return data


class HeuristicStrategist:
    """无模型 fallback：把候选翻译成可执行动作，但不越过授权。"""

    name = "heuristic"

    def propose(self, context):
        candidates = context.get("candidates") or []
        if not candidates:
            return Proposal(None, None, "没有候选，停止", source=self.name)
        top = candidates[0]
        cid = top.get("id")
        ctype = top.get("type")

        if ctype in ("http", "http_session", "local") and top.get("action"):
            return Proposal(
                candidate_id=cid, action=validate_action(top["action"]),
                rationale=top.get("hypothesis", "") or "队首是带结构化 action 的验证动作",
                source=self.name, confidence=0.6,
                expected_signal=str(top.get("expected_signal") or ""),
            )

        if ctype == "gate" and top.get("action"):
            return Proposal(
                candidate_id=cid, action=validate_action(top["action"]),
                rationale=top.get("hypothesis", "") or "已确认 finding 需要过闸门",
                source=self.name, confidence=0.55,
                expected_signal=str(top.get("expected_signal") or "gate 返回明确等级与 reportable"),
            )

        if ctype == "source-review":
            action = _local_action_for(top)
            if action:
                return Proposal(
                    candidate_id=cid, action=action,
                    rationale="source-review 转成只读 source_grep，先取事实再决定下一步",
                    source=self.name, confidence=0.5,
                        expected_signal=str(top.get("expected_signal") or "命中入口/调用点/错误语义"),
                )

        return Proposal(
            candidate_id=cid, action=None,
            rationale="队首不是可自动执行的动作（%s）；留给宿主" % ctype,
            source=self.name, confidence=0.0,
        )


class LLMStrategist:
    """可选模型 strategist；模型只提议 Action，仍由 validate_action/Policy 双重校验。"""

    name = "llm"

    def __init__(self, call=None, host=None, fallback=None, timeout=60, stub_path=None):
        self.host = host or OpenAICompatibleHost()
        self.call = call
        self.stub_path = str(stub_path or "") or None
        self._stub_replies = []
        self._stub_index = 0
        if self.stub_path:
            self._stub_replies = _load_stub(self.stub_path)
            self.call = self._stub_call
        if self.call is None and self.host.available():
            self.call = self.host.call
        self.fallback = fallback or HeuristicStrategist()
        self.timeout = timeout

    def _stub_call(self, prompt):
        if self._stub_index >= len(self._stub_replies):
            raise _StubExhausted("llm-stub exhausted")
        reply = self._stub_replies[self._stub_index]
        self._stub_index += 1
        return reply

    def available(self):
        return callable(self.call)

    def _write_proposals(self, context, items):
        """new_candidates 只落盘，不进 frontier/candidates/执行队列。"""
        root = (context.get("target") or {}).get("root")
        if not root:
            return []
        records = []
        path = Path(root) / "campaign-proposals.jsonl"
        for item in items or []:
            if not isinstance(item, dict):
                continue
            raw_action = item.get("suggested_action")
            invalid = False
            normalized = None
            if raw_action is not None:
                try:
                    normalized = validate_action(raw_action)
                except Exception:
                    invalid = True
            rec = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S+08:00"),
                "writes_frontier": False,
                "source": "llm",
                "suggested_action": normalized if normalized is not None else raw_action,
                "expected_signal": str(item.get("expected_signal") or ""),
                "rationale": str(item.get("rationale") or ""),
                "invalid": invalid,
            }
            if invalid:
                rec["raw_suggested_action"] = raw_action
            records.append(rec)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return records

    def propose(self, context):
        if not self.available():
            p = self.fallback.propose(context)
            p.source = "heuristic-no-llm"
            p.error = "LLM 未配置（AIPENTEST_LLM_BASE_URL/MODEL 为空），已回落 heuristic"
            return p
        prompt = self._prompt(context)
        try:
            raw = self.call(prompt)
            data = raw if isinstance(raw, dict) else json.loads(raw)
            proposals = self._write_proposals(context, data.get("new_candidates") or [])
            cid = data.get("candidate_id")
            if not cid:
                return Proposal(None, None, "模型没有选择候选", source=self.name,
                                confidence=0.0, new_candidates=proposals)
            candidate = next((c for c in (context.get("candidates") or [])
                              if c.get("id") == cid), None)
            if not candidate:
                raise ValueError("模型选择了不存在的候选: %s" % cid)
            action = data.get("action") or candidate.get("action")
            if action:
                action = validate_action(action)
                if _same_local_retry(context, cid, action):
                    if not str(data.get("pivot_reason") or "").strip():
                        raise ValueError("上一轮 local 0 命中，禁止同一 candidate+patterns 重试；必须给 pivot_reason")
            return Proposal(
                candidate_id=cid, action=action,
                rationale=str(data.get("rationale") or "")[:500],
                source=self.name,
                confidence=min(1.0, max(0.0, float(data.get("confidence") or 0.0))),
                expected_signal=str(data.get("expected_signal")
                                    or candidate.get("expected_signal") or ""),
                pivot_reason=str(data.get("pivot_reason") or ""),
                pivot_override_reason=str(data.get("pivot_override_reason") or ""),
                new_candidates=proposals,
            )
        except _StubExhausted as e:
            p = self.fallback.propose(context)
            p.source = "llm-stub-exhausted"
            p.error = "llm-stub 已用完，回落 heuristic: %s" % e
            return p
        except Exception as e:
            p = self.fallback.propose(context)
            p.source = "llm-fallback"
            p.error = "LLM strategist 不可用: %s: %s" % (type(e).__name__, e)
            return p

    @staticmethod
    def _prompt(context):
        """固定 5 块；不把整个 context 一次性塞给模型。"""
        candidates = context.get("candidates") or []
        history = (context.get("history") or [])[-3:]
        decisions = (context.get("decisions") or [])[-3:]

        lines = [
            "A. 任务与硬约束",
            "- 这是授权渗透测试；只在 scope 内目标动作。",
            "- 方法不设限：读/写/上传/删除/状态变更/PoC/提权/横向/批量/并发验证均按 scope/constraints/预算/速率放行，不自我限制为只读；WAF 拦截换编码/参数/方法/头/入口继续。",
            "- 禁止 shell/cmd/exec/command 字段（payload_synthesize 白名单模板的 command 业务参数除外，且只合成不发送）。",
            "- 只能从 B 的 candidates 里选 candidate_id；不能新增 scope 外主机。",
            "- 上一轮 hit=False 且 action_kind=local：禁止同一 candidate_id + 同 patterns；",
            "  必须给 pivot_reason，或换 candidate/patterns/root。",
            "",
            "B. 候选（score / score_reasons / expected_signal）",
        ]
        for c in candidates:
            lines.append(json.dumps({
                "id": c.get("id"),
                "type": c.get("type"),
                "hypothesis": c.get("hypothesis"),
                "score": c.get("score"),
                "score_reasons": c.get("score_reasons"),
                "expected_signal": c.get("expected_signal"),
                "action": c.get("action"),
                "local_action": c.get("local_action"),
            }, ensure_ascii=False))

        lines += ["", "C. 最近 3 轮 history"]
        for h in history:
            lines.append(json.dumps({
                "candidate_id": h.get("candidate_id"),
                "action_kind": h.get("action_kind"),
                "hit": h.get("hit"),
                "why": h.get("why"),
                "expected_signal": h.get("expected_signal"),
                "patterns": h.get("patterns"),
            }, ensure_ascii=False))

        lines += ["", "D. 最近 3 条 decisions"]
        for d in decisions:
            lines.append(json.dumps({
                "suggested_status": d.get("suggested_status"),
                "rationale": d.get("rationale"),
                "what_would_change_it": d.get("what_would_change_it"),
                "node_id": d.get("node_id"),
                "confidence": d.get("confidence"),
            }, ensure_ascii=False))

        lines += [
            "",
            "E. 输出 schema（只输出 JSON，不要 Markdown）",
            '{"candidate_id":"...","action":{...}?,"rationale":"...",'
            '"expected_signal":"...","confidence":0.0,'
            '"pivot_reason":"...","pivot_override_reason":"...",'
            '"new_candidates":[{"suggested_action":{...},"expected_signal":"...","rationale":"..."}]}',
            "- 若上游已给出 pivot，candidate_id 必须是 pivot.candidate_id；只有命中白名单理由才可填 pivot_override_reason（pivot 目标已 tried / 不在 scope / 需要未给授权），否则会被拒绝。",
            "- new_candidates 只是建议，不会执行、不会进 frontier；suggested_action 必须过结构校验。",
            "- 没有合适候选时 candidate_id=null；不要编造候选。",
        ]
        return "\n".join(lines) + "\n\n" + prompt_mod.OPSEC_BLOCK.strip()
