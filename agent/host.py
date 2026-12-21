#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent.host —— OpenAI-compatible 模型宿主适配器。

环境变量：
  AIPENTEST_LLM_BASE_URL   例如 https://api.example.com/v1
  AIPENTEST_LLM_API_KEY
  AIPENTEST_LLM_MODEL

它只负责把 prompt 变成文本；不解析 Action、不执行、不读目标文件。
没有配置或调用失败时，LLMPlanner 会回落到 RulePlanner。
"""
import json
import os
import urllib.error
import urllib.request


class OpenAICompatibleHost:
    name = "openai-compatible"

    def __init__(self, base_url=None, api_key=None, model=None, timeout=60):
        self.base_url = (base_url or os.environ.get("AIPENTEST_LLM_BASE_URL")
                         or "").rstrip("/")
        self.api_key = api_key or os.environ.get("AIPENTEST_LLM_API_KEY") or ""
        self.model = model or os.environ.get("AIPENTEST_LLM_MODEL") or ""
        self.timeout = float(timeout)

    def available(self):
        return bool(self.base_url and self.model)

    def call(self, prompt):
        if not self.available():
            raise RuntimeError("未配置 AIPENTEST_LLM_BASE_URL/MODEL")
        endpoint = self.base_url + "/chat/completions"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "只输出 JSON，不要 Markdown。"},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.1,
        }
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json",
                     **({"Authorization": "Bearer " + self.api_key} if self.api_key else {})},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                data = json.loads(r.read().decode("utf-8", "ignore"))
        except urllib.error.HTTPError as e:
            raise RuntimeError("LLM HTTP %s: %s" % (e.code, e.reason))
        except Exception as e:
            raise RuntimeError("LLM 调用失败: %s: %s" % (type(e).__name__, e))
        try:
            return data["choices"][0]["message"]["content"]
        except Exception:
            raise RuntimeError("LLM 响应缺少 choices[0].message.content")
