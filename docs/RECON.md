# RECON —— 侦察图（P1）

把「测过什么 / 没测什么」变成可复算的结构化账本，而不是凭感觉。
基线侦察与后续读/写/PoC/批量/参数验证均走 `core.Executor` → `Policy`（scope/预算/速率/约束；方法按 scope/constraints 放行，不预设只读）。

> v5.3：`baseline.py` 默认保存脱敏正文（`evidence/baseline/body/<sha12>.<ext>`）；
> `recon/extract.py` 从正文抽 form/input/a/script，自动生成 `login-chunk.json`；
> `crawl` 根路径与 baseline 页里的 `<script src>` 必入队，避免「没有 `<a>` → requests:0」。

## 1. 四图 + 覆盖账本

落盘在 `target/recon/`，各自带 schema 校验（`schemas/recon-*.schema.json`）：

| 文件 | 内容 | 关键字段 |
|---|---|---|
| `assets.json` | 资产（host 集合） | `id,label,hosts,kind,source,evidence` |
| `endpoints.json` | 端点（URL+method 幂等） | `id,asset_id,url,host,path,method,status,content_type,evidence,tags` |
| `params.json` | 参数 | `id,endpoint_id,name,location,type,required,reflected,evidence` |
| `auth_surfaces.json` | 认证面 | `id,asset_id,endpoint_id,kind,method,fields,roles` |
| `coverage.json` | 覆盖账本 | `endpoints_total/tested,params_total/tested,gaps,out_of_scope_refs,unknown` |

ID 规则：`sha256(canonical_json)[:16]`；同一 canonical URL/method 幂等，重复 ingest 不新增。
写入原子化（`.tmp` → replace），旧文件留 `.<ts>.bak`。

## 2. 模块

- `recon/model.py`：`ReconGraph` 内存容器 + 幂等 add + 原子写 + 轻量 schema 校验。
- `recon/ingest.py`：从 scope/baseline/traffic 收编已知端点。
- `recon/crawl.py`：只读爬取展开链接/表单；预扫描收集 `observed_404`，
  按 canonical URL 跨方法保守跳过；遇 404 `remove_endpoint`（连同 params/auth）。
- `recon/parser.py` / `recon/js.py` / `recon/params.py` / `recon/auth.py`：HTML/JS/参数/认证面抽取。
- `recon/coverage.py`：`compute(target, graph)` 推导测过/没测 + 缺口。
- `recon/queue.py` / `recon/to_frontier.py`：候选队列与 frontier 衔接。
- `html_finds.py`：扩展抽取（title/forms/scripts/links），保旧接口。

## 3. CLI

```bash
python3 recon.py ingest   --target T          # 收编已知面
python3 recon.py crawl    --target T --max-pages 20
python3 recon.py show     --target T          # 打印四图摘要
python3 recon.py coverage --target T          # 覆盖账本
python3 recon.py suggest  --target T          # 下一步建议（不执行）
```

## 4. 范围与负控

- 范围外链接进 `coverage.out_of_scope_refs`，**不**生成端点、**不**发请求。
- 无证据的猜测进 `unknown`，不写正式图。
- 404 根路径不生成假端点；跨方法保守跳过，避免误报面。

## 5. 与闭环的衔接

`agent/hypothesis.py` 读四图 + coverage + 测试目录生成候选；
宿主 agent 每轮重算 coverage，已测端点缺口归零时即无新面。