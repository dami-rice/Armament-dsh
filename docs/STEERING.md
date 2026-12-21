# STEERING —— 人在环路操舵（v5.4）

人不被逐项提问；人改方向，框架下一轮就按新方向走，**不重启进程**。

## 1. 事件

`target/steer.jsonl` 追加：

```json
{"seq":1,"kind":"hint","payload":{"text":"优先 /api，关注越权"},"consumed":false}
```

| kind | payload | 作用 |
|---|---|---|
| `hint` | `text` | 下一轮规划读到的方向提示；影响 rotation 候选排序 |
| `intent` | `url/method/headers` | 直投一条只读意图，最高优先，执行后标 consumed |
| `goal` | `text` | 新增目标；若任务已停，写 `resume.requested` |
| `constraint` | `allow/deny` | 注入 `constraints.json`，deny 优先 |

## 2. CLI

```bash
python3 steer.py add-hint --target T --text "优先 /api"
python3 steer.py add-intent --target T --url https://h/api/users --method POST
python3 steer.py set-goal --target T --text "验证 /admin 访问控制"
python3 steer.py set-constraint --target T --allow "GET /api/*"
python3 steer.py set-constraint --target T --deny "/logout"
python3 steer.py status --target T
python3 steer.py resume --target T
```

`status` 输出目标、路线计数、线索、待批卡片、最近的 reviewer 裁决。

## 3. 消费顺序（宿主 agent 每轮）

1. kill switch / watchdog；
2. `steer.next_events(after_seq)`：先执行直投 intent，hint 更新排序；
3. surface（登录面只读）→ gap_engine → rotation → oracle；
4. 写候选 → reviewer → scope 内放行；
5. 路线用尽 → `routes_exhausted`。

## 4. 约束文件

`target/constraints.json`：

```json
{"allow":["GET /api/*"],"deny":["/logout","POST /admin/*"]}
```

`reviewer` 在规则阶段读取：deny 直接拒绝，未覆盖的写动作 ask。
约束是**收紧**，不能放宽 scope/OPSEC 红线。

## 5. 目标与恢复

- `set-goal` 只新增 open 目标；不会自动把旧目标标 met。
- `resume_requested=true` 时 `steer resume` 只清标记，不自动执行；
  下一步由宿主 agent 读 `body status` 后决定；核心 `campaign` 无自动驾驶，启用 `sidecar/` 时由角色循环驱动。
- 目标关闭必须显式 `goals.close(status=met|abandoned)`；框架不代替人宣布达成。
