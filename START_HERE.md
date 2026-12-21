# START_HERE —— Armament

> 宿主是大脑，框架是盔甲。只用于**已获得明确授权**的安全测试与漏洞复现。
> 详细操作看 `SKILL.md`；项目介绍看 `README.md`。

## 两条命令启动

在技能包根目录（或仓库根目录）执行，PowerShell 若中文乱码先设 `$env:PYTHONUTF8="1"`：

```powershell
python body.py --target ./eng mission bootstrap --scope 127.0.0.1:8000 --lab --brief
python body.py --target ./eng host next --brief --json
```

- 本地靶机加 `--lab`；真实目标不要加。scope 必须是精确 `host:port`。
- 已 `init` 过目标时，第一步可只写 `mission bootstrap --brief`。
- `--brief` 省略重复 prompt 正文，按每张卡的 `prompt_file` 读取；`host next --brief` 裁剪展示字段但决策不变（去掉 `--brief` 看完整信息）。
- 省略 `--file` 时会复用 `./eng/MISSION.md`，没有就按 scope 自动生成最小任务单（默认 2 个 Worker、宿主驱动）。要写自定义目标/禁测项，先创建 `./eng/MISSION.md`（结构见 `references/03-mission.md`）。

## 跑起来

`host next --json` 返回 `next_action.code`，一次只做一个动作，做完再问下一次。
`CREATE_*` 用卡里的 `must_run` 原样执行，并把 `prompt_file` 的正文原样交给角色；Planner / Worker / Verifier 必须是独立子代理；
Verifier 等 `CREATE_VERIFIER` 再拉；`WAIT` 就是等；遇到 `BLOCKED_REQUEST` 转告用户。

## 不用先做的事

`preflight.py`、`selftest_gate.py`、`prompt_lint.py`、`check_roles.py`、`apf.py setup`、`host list/current`、Dashboard 都**不是启动前提**，
有问题或要进阶再用。项目库（`--project`）、多宿主适配、旁路/证据细节分别见 `references/` 与 `SKILL.md`。