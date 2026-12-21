# Armament DSH 漏洞标准（vuln-standard/v1）

Armament DSH 使用**平台无关的默认漏洞标准**判断一条发现是否成立、如何定级、是否达到可报告门槛。默认标准是内置的 `reporting/standards/dsh.json`（`Armament DSH 通用漏洞标准 v1.0`），不再默认套用 EDUSRC 的平台口径；EDUSRC / ByteSRC 只作为可选导出 profile，不污染核心结论。

## 1. 默认标准的四件事

| 项目 | 默认值 | 含义 |
|---|---|---|
| 必填证据段 `required_segments` | `entry`、`controllability`、`sink` | 缺任意一段都不能标记为可报告漏洞 |
| 等级 `levels` | `critical` 严重 / `high` 高危 / `medium` 中危 / `low` 低危 / `info` 信息 | 内部等级键固定，保证数据库、筛选和报告兼容；中文标签可自定义 |
| 定级 `grading` | 默认 `medium`；需认证 -1 档；条件受限 -1 档；批量 PII +1 档 | 先按 `category_defaults` 取分类基级，再按标记调整 |
| 可报告门槛 `reportable` | `min_severity=low`；`require_evidence=true`；`require_segments=true`；`exclude_keywords=[]` | 只有 `confirmed` + 证据文件存在 + 三段齐全 + 等级 ≥ low + 未命中排除词才算 `reportable` |

### 三段证据

- **entry**：入口与可控输入——端点/方法/参数、认证与角色上下文、可控输入来源。
- **controllability**：可控性与复现差分——实际 payload / 测试请求、基线对照、重复复现结果，证明输入确实受测试者控制。
- **sink**：影响汇聚与后果证明——响应、状态变化、回连、数据读取量、权限结果等实际影响证据。

Worker 写 finding 时可通过 `armament_record(kind="finding")` 的 `segments` 字段（或 `data.segments`）提交；Router 可通过 `armament_finding_record` 的 `segments` 提交；之后可用 `body.py record --kind finding --id <id> --append-evidence sink=...` 补段。

### 默认分类等级（节选）

- **critical**：`rce` / `command-injection` / `deserialization` / `deserialization-rce`
- **high**：`sqli` / `ssrf` / `auth-bypass` / `upload` / `arbitrary-file-write` / `arbitrary-file-read` / `idor` / `lfi` / `traversal` / `xxe` / `unauthorized-access` / `access-control` / `broken-access-control` / `default-credentials` / `privilege-escalation`
- **medium**：`xss` / `csrf` / `open-redirect` / `info-disclosure` / `config` / `misconfiguration` / `weak-auth` / `weak-password` / `business-logic` / `payment-logic` / `rate-limit` / `cors`
- **low**：`clickjacking` / `verbose-error` / `directory-listing`
- **info**：`info` / `observation`
- 未命中分类时回退 `grading.default_level`（默认 `medium`）。

### confirmed 与 reportable 的区别

- **confirmed**：必须基于真实可复现观测，并由独立 Verifier 复核（`armament_finding_verify(result="confirm")` 或 `body.py verify`）。Worker 只能写 `open_proof_gap` 候选，不能自己确认。
- **reportable**：在 confirmed 基础上，满足当前标准的证据文件、三段证据、最低等级和排除词要求。它只代表达到 DSH 报告门槛，**不代表** EDUSRC、ByteSRC 等任何平台一定收录。

升级到 `critical/high` 仍然不会让缺段或证据不存在的 finding 变成 `reportable`；等级和可报告性是两条独立判断。旧数据里 `severity=high` 但缺段的发现会保留原等级，但 `reportable=false`，并在 `missing_segments` 中列出待补段。

## 2. 用户自定义标准

用户可以为单个目标覆盖默认标准，路径为：

```
<target>/vuln-standard.json
```

优先级：`<target>/vuln-standard.json`（用户自定义） > 内置 `reporting/standards/dsh.json`。自定义文件非法时自动回退内置标准，并在界面/工具输出的 `error` 字段给出原因。

自定义文件是**覆盖层**：只写想改的字段，其余继承 DSH 默认；`set` 写入时会展开成完整标准保存。每次 `set` / `reset` 都会追加审计：

```
<target>/ops/standard-audit.jsonl
```

### 方式 A：在 DSH 对话中让 Router 设置（推荐）

只用自然语言告诉 Router，例如：

> 本项目漏洞标准改成：可报告最低等级 medium，排除词加“测试环境”，信息泄露按 low 定级。

Router 会先复述将要改变的字段，调用：

1. `armament_standard(action="validate", standard="{...}")` 校验；
2. 用户确认后 `armament_standard(action="set", standard="{...}")` 保存并重算 finding；
3. `armament_standard(action="show")` 查看当前生效标准；
4. `armament_standard(action="reset")` 恢复内置 DSH 默认。

也可以把标准写到本机 JSON 文件，用 `standard_file` 传路径（如 `standard_file="D:/standards/my-team.json"`）。Worker 只能读取当前标准，不能修改。

### 方式 B：命令行

```bash
python reporting/standard.py --target <目标目录> show
python reporting/standard.py --target <目标目录> validate --file my-standard.json
python reporting/standard.py --target <目标目录> set --file my-standard.json --by user
python reporting/standard.py --target <目标目录> reset --by user
python reporting/standard.py --target <目标目录> eval --finding-id F-xxx
```

### 方式 C：直接放文件

把覆盖层 JSON 保存为 `<target>/vuln-standard.json`，下次打开仪表盘或导出视图时生效。

## 3. 自定义字段

顶层允许字段：

| 字段 | 类型 | 说明 |
|---|---|---|
| `schema` | string | 必填，固定 `vuln-standard/v1` |
| `id` | string | 1–64 位小写字母/数字/`._-`；不写继承 `dsh` |
| `name` | string | 1–120 字符 |
| `version` | string | 1–40 字符 |
| `description` | string | ≤4000 字符 |
| `based_on` | string | ≤80 字符；不写自动记为 `dsh@<版本>` |
| `required_segments` | string[] | `entry` / `controllability` / `sink` 的子集，不允许未知段或重复 |
| `segment_labels` | object | 仅允许三个固定段键，值为 1–40 字符中文标签 |
| `levels` | object | 键仅允许 `critical/high/medium/low/info`；值可含 `label`（1–20 字符）与 `rank`（整数） |
| `grading` | object | 允许 `default_level`、`auth_required_downgrade`、`conditional_downgrade`、`pii_bulk_upgrade`（0..4 整数）、`category_defaults`（分类 → 等级） |
| `reportable` | object | 允许 `min_severity`、`require_evidence`（bool）、`require_segments`（bool）、`exclude_keywords`（≤200 项、每项 1–80 字符） |
| `guidance` | string | ≤4000 字符 |

> 说明：内部等级排序当前固定为 `info < low < medium < high < critical`，`levels.<等级>.rank` 目前作为元数据保留，不改变内部排序；中文标签用于界面与报告展示。`grading.category_defaults` 按分类键合并：写同名分类会覆盖内置等级，未写的内置分类继续保留。`reportable.exclude_keywords` 写了会整体替换内置排除词列表（默认为空）。

完整 JSON Schema 见 `docs/vuln-standard.schema.json`，最小示例见 `docs/examples/vuln-standard-custom.example.json`。

### 示例：团队自定义覆盖层

```json
{
  "schema": "vuln-standard/v1",
  "id": "team-web",
  "name": "团队 Web 测试标准",
  "version": "1.0",
  "based_on": "dsh@1.0",
  "reportable": {
    "min_severity": "medium",
    "exclude_keywords": ["测试环境", "演示数据"]
  },
  "grading": {
    "category_defaults": {
      "info-disclosure": "low",
      "business-logic": "high"
    }
  },
  "required_segments": ["entry", "controllability", "sink"]
}
```

## 4. 与 EDUSRC / ByteSRC 的关系

- `reporting/standard.py`：默认核心标准，平台无关。
- `reporting/edusrc.py`：EDUSRC 平台专用口径，保留为可选 profile；使用 `python report.py --format edusrc` 或显式调用其 API 时生效。
- 默认导出（`generic-json` / `generic-markdown`）与仪表盘计数均按 DSH 标准计算；平台是否收录、平台等级映射需按对应平台另行判断。

## 5. 常见状态解释

- `reportable=false` 且 `missing_segments` 非空：缺证据段，保持待补证；补段后用 `body.py record ... --append-evidence` 或让 Worker 重写 finding。
- `reportable=false` 且原因是证据路径不存在：先补真实证据文件（必须位于目标目录内且非空）。
- `reportable=false` 且等级低于 `min_severity`：当前标准不把它放进可报告清单，但保留为已确认发现。
- `reportable=false` 且命中排除词：按当前标准不收录，先补真实影响或调整标准。
- `source=builtin-fallback`：目标级 `vuln-standard.json` 无效，系统回退内置标准并在 `error` 显示原因；修正或 `reset` 即可。