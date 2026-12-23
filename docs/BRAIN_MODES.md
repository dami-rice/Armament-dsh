# BRAIN_MODES —— 框架与宿主 agent 的分工（v7.5.0）

v7.5.0 移除了 `loop.py` / `campaign.py` / `auto_loop.py` 三个自动闭环。
现在只有**一种模式**：宿主 agent 是大脑，框架是躯体。

## 1. 边界

| 谁做 | 做什么 |
|---|---|
| 宿主 agent（豆包 / Claude Code / 自研） | 读状态、选下一步、决定打哪个参数、判断目标是否达成 |
| 框架（`body.py` / `capture.py` / `frontier.py`） | 锁 scope、算预算、记账本、存证据、卡闸门、出报告 |

框架**不做**：自己选候选、自己循环、自己判定"打完收工"、自己决定换目标。

## 2. 标准一轮

```bash
# 1) 看约束与事实
python3 body.py --target T status
python3 body.py --target T candidates        # 未测面 / 缺口
python3 frontier.py --target T list          # 候选（只建议）

# 2) agent 自己决定打哪个，然后只走这一个出口
curl -q -K <target>/inventory/proxy-logs/curlrc http://host:port/path

# 3) 落 finding（要证据）
python3 body.py --target T record --endpoint ep:... --param p:... --class sqli.error \
  --verdict confirmed --evidence evidence/...json

# 4) 收口前自查
python3 body.py --target T can-close
python3 audit.py --target T
```

## 3. 认证

认证面按授权测试：可注入/复用 Cookie、Token，也可用授权测试账号或凭据登录、做验证码/口令/默认口令测试；不预设只读/不爆破禁令：

```bash
python3 body.py --target T inject-auth --cookie "SESSION=..."
```

`auth_context.py set-policy --policy auto` 可按授权配置自动登录/凭证测试；
登录失败不等于整体停止，记录 open_proof_gap 或换认证路径继续。

## 4. 评测驱动器不是产品模式

`eval/auto_driver.py` 只在 `eval/run_eval.py` 里用于跑 127.0.0.1 lab 的
precision/recall，没有产品入口，也不被任何产品路径 import。

## 5. 不变量

- 只在 scope 精确 host:port 内；
- 所有请求进 traffic / probe-ledger；
- 写动作在 scope 内放行，越界一律拒绝；
- AI 不签 `close-goal`；
- 报告只从 state.db 的 canonical findings 生成；
- watchdog 触发时 mproxy guard 直接拒绝发包（返回 409/403 guard 码）。
