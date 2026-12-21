# -*- coding: utf-8 -*-
"""P5 豆包内置浏览器（bib）回填桥。

不自动调度；宿主 agent 用 omni_device_use 取 outerHTML / screenshot 后调用：
- record_page(target, url, html, screenshot_path, title)
- record_chain_step(target, chain_id, step, status, note)

bib 流量不进 recorder，所以门禁接受 `browser_via=bib` + html_sha + 截图。
"""
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from proto import inventory, paths  # noqa: E402

try:
    import redact as _redact
except Exception:
    _redact = None


def _safe(text):
    text = str(text or "")
    if _redact:
        try:
            text, _findings = _redact.redact(text)
        except Exception:
            pass
    return text


def _access_path(target):
    return paths.target_dir(target) / "inventory" / "browser-access.json"


def _mark(target, url, fields):
    p = _access_path(target)
    data = paths.read_json(p, {}) or {}
    if not isinstance(data, dict):
        data = {}
    row = data.get(url) or {}
    row.update(fields)
    row["updated_at"] = paths.now_iso()
    data[url] = row
    paths.write_json(p, data)


def record_page(target, url, html, screenshot_path="", title=""):
    target = paths.target_dir(target)
    uid = inventory.url_id("GET", url)
    hp = target / "evidence" / "pages-html" / ("%s.html" % uid)
    hp.parent.mkdir(parents=True, exist_ok=True)
    safe = _safe(html)
    hp.write_text(safe, encoding="utf-8")
    sp = ""
    if screenshot_path and Path(screenshot_path).exists():
        shot = target / "evidence" / "screenshots" / ("%s.png" % uid)
        shot.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(screenshot_path, shot)
        sp = str(shot)
    _mark(target, url, {"html_path": str(hp), "parsed": True, "browser_via": "bib",
                        "screenshot": sp, "html_sha": paths.safe_id(safe, "", 16),
                        "title": title or ""})
    inventory.build(target)
    return {"ok": True, "url_id": uid, "html_path": str(hp), "screenshot": sp}


def record_chain_step(target, chain_id, step, status, note=""):
    target = paths.target_dir(target)
    row = {"schema": "bib-chain-step/v1", "chain_id": str(chain_id),
           "step": step, "status": str(status), "note": str(note or ""),
           "at": paths.now_iso()}
    paths.append_jsonl(target / "evidence" / "bib-chain-steps.jsonl", row)
    # 把 bib 的链进度同步到 gates 读取的 evidence/chain-{id}.json，
    # 否则浏览器走查做了、门禁仍报 BUSINESS_CHAIN_UNDOCUMENTED。
    cp = target / "evidence" / ("chain-%s.json" % str(chain_id))
    data = paths.read_json(cp, {}) or {}
    steps = data.get("steps") if isinstance(data, dict) else []
    if not isinstance(steps, list):
        steps = []
    steps.append({"step": step, "status": str(status), "note": str(note or ""),
                  "browser_via": "bib", "at": row["at"]})
    statuses = [str(s.get("status") or "") for s in steps]
    if statuses and all(s == "error" for s in statuses):
        overall = "error"
    elif any(s in ("error", "partial", "delegated") for s in statuses):
        overall = "partial"
    else:
        overall = "done"
    paths.write_json(cp, {"schema": "browser-chain/v1", "id": str(chain_id),
                          "walkthrough_status": overall, "steps": steps,
                          "browser_via": "bib", "at": row["at"]})
    return {"ok": True, "row": row, "walkthrough_status": overall}
