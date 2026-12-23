# P5 浏览器走查

## 本机 runner

```powershell
$env:PYTHONUTF8="1"
pip install -r browser/requirements.txt
python browser/runner.py --target T --base http://127.0.0.1:8081 `
  --proxy http://127.0.0.1:18080
# 从入口自动 BFS（同源 GET，最多 30 页、2 层）
python browser/runner.py --target T --base http://127.0.0.1:8081 `
  --crawl --max-pages 30 --max-depth 2
```

- `channel="chrome"` 使用系统 Chrome，不下载 Playwright 浏览器。
- `GET` 走 runner；`POST` 只写 `inventory/pending-writes.jsonl`，统一经 mproxy 旁路发送。
- 每页落 `evidence/pages-html/{URLID}.html` 和 `evidence/screenshots/{URLID}.png`，并写
  `inventory/browser-access.json`（`parsed=true` / `browser_via=chrome`）。
- 缺 Playwright 时返回 `SKIP`，不阻塞主流程。

## 内置浏览器（bib）回填

宿主 agent 用 `omni_device_use` 打开页面，取 `outerHTML` 与截图后调用：

```python
from browser import bib_bridge
bib_bridge.record_page(target, url, html, screenshot_path, title)
bib_bridge.record_chain_step(target, "login-flow", "step-1", "done", "note")
```

bib 流量不进 recorder；门禁接受 `browser_via=bib` + `html_sha` + 截图作为等效证据。

## 边界

- 只记录业务链走通状态 `done|partial|skipped`，不做业务正确性判定。
- HTML 落盘前统一过 `redact.py`。
- 写请求也必须经 mproxy 旁路，runner 不直连。
