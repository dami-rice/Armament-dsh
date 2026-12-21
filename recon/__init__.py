# -*- coding: utf-8 -*-
"""recon —— 授权 scope 内的只读侦察图（v5.2 / P1）。

只做同 scope 内的只读展开：不猜、不爬范围外、不发写请求。
所有网络动作仍走 core.Executor → core.Policy → adapter。
"""