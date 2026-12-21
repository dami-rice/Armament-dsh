"""从 HTML body 抽事实：forms / links / scripts / title。

L1 能力层：纯解析，不发包、不做判断。只回答"页面自己说了什么"，
由决策层决定下一步用哪条事实。

v5.2 保持旧接口（links/scripts 仍是 URL 字符串列表），新增：
- form：enctype / required_fields / input_types / has_file / has_csrf_token
- link_details：url / rel / is_external
- script_details：url / type / is_external
"""

from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms, self.links, self.scripts = [], [], []
        self.title, self._in_title = "", False
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._form = {"action": a.get("action", ""),
                          "method": (a.get("method") or "get").lower(),
                          "enctype": a.get("enctype", ""),
                          "id": a.get("id", ""), "fields": []}
        elif tag == "input" and self._form is not None:
            name = a.get("name", "")
            if name:
                self._form["fields"].append({
                    "name": name, "type": a.get("type") or "text",
                    "required": "required" in a})
        elif tag == "a":
            href = a.get("href", "").strip()
            if href:
                self.links.append((href, a.get("rel", "")))
        elif tag == "script":
            src = a.get("src", "").strip()
            if src:
                self.scripts.append((src, a.get("type", "")))
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def _external(url, base_url):
    try:
        return urlsplit(url).netloc.lower() != urlsplit(base_url).netloc.lower()
    except Exception:
        return False


def extract(body, base_url):
    p = _Parser()
    try:
        p.feed(body or "")
    except Exception:
        pass
    forms = []
    for f in p.forms:
        action = (f.get("action") or "").strip()
        fields = f.get("fields", [])
        types = {x["name"]: x["type"] for x in fields}
        forms.append({
            "action": urljoin(base_url, action) if action else base_url,
            "method": f.get("method") or "get",
            "id": f.get("id", ""),
            "fields": [x["name"] for x in fields],
            "field_types": types,
            "enctype": f.get("enctype", ""),
            "required_fields": [x["name"] for x in fields if x.get("required")],
            "input_types": types,
            "has_file": any(x["type"] == "file" for x in fields),
            "has_csrf_token": any(
                ("csrf" in x["name"].lower() or "token" in x["name"].lower())
                and x["type"] == "hidden" for x in fields),
        })
    links, link_details, seen = [], [], set()
    for h, rel in p.links:
        if h.startswith(("#", "javascript:", "mailto:")):
            continue
        u = urljoin(base_url, h)
        if u not in seen:
            seen.add(u)
            links.append(u)
            link_details.append({"url": u, "rel": rel, "is_external": _external(u, base_url)})
    scripts, script_details = [], []
    for s, stype in p.scripts:
        u = urljoin(base_url, s)
        if u not in scripts:
            scripts.append(u)
            script_details.append({"url": u, "type": stype,
                                   "is_external": _external(u, base_url)})
    return {"schema": "html-facts/v1", "base_url": base_url,
            "title": p.title.strip(), "forms": forms,
            "links": links, "scripts": scripts,
            "link_details": link_details, "script_details": script_details}