# -*- coding: utf-8 -*-
"""oracles —— 5 类 benign canary 差异判定（v5.2 / P2）。

只做良性 canary 与差异判定；不提供破坏性 payload，不拖数据，不执行脚本。
三态：confirmed / ruled_out / open_proof_gap；每个判定带证据。
"""