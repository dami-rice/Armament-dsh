#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""harvest_static.py —— 静态 JS/HTML 批量 harvest（recon-web Phase 1）。

参考模板：先复制到 OUTDIR，按目标改 endpoint 正则/publicPath/exclude，再运行。
用法: python3 harvest_static.py <URL> <OUTDIR> --target <TARGET_DIR>
         （--target 或 APF_TARGET 绑定框架 target；出网走 probe.py batch）
产出: api_static.txt / routes.txt / js/*.js / harvest_summary.json

铁律：>100KB 的 bundle 不进 agent 上下文，只落盘 + 正则批处理。
"""
import sys, re, os, json, hashlib, urllib.request, ssl, time
from urllib.parse import urljoin
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[2] / '_shared'))
import probe_gate  # noqa: E402  唯一出网通道（probe.py batch）

HEAD = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}

# 按目标改：API 路径正则（可调）
API_PATTERNS = [
    r'["\'](/api/[A-Za-z0-9_\-/{}.]+)["\']',
    r'["\'](/[A-Za-z0-9_\-]+/[A-Za-z0-9_\-/.]+\.(?:aspx|ashx|asmx|do|action|json))["\']',
    r'["\']([A-Za-z0-9_\-/]+\.(?:aspx|ashx|asmx))["\']',
    r'(?:baseURL|baseUrl|apiBase)\s*[:=]\s*["\']([^"\']+)["\']',
    r'["\'](/[a-zA-Z]+/v\d+/[A-Za-z0-9_\-/.]+)["\']',
]
ROUTE_PATTERNS = [
    r'path\s*:\s*["\']([^"\']+)["\']',
    r'["\'](#[A-Za-z0-9_\-/]+)["\']',
]
MAX_JS = 200  # 最多下载 200 个 JS，防跑飞


def fetch(url, timeout=12):
    """经 probe_gate 出网，返回 (状态码或 None, body, headers/error)。"""
    try:
        r = probe_gate.fetch(url, 'GET', headers=HEAD, timeout=timeout)
        return r.status, r.read(), dict(r.headers)
    except Exception as e:
        return None, b'', {'error': str(e)[:80]}


def main():
    argv = list(sys.argv[1:])
    if '-h' in argv or '--help' in argv:
        print(__doc__); return 0
    target = ''
    if '--target' in argv:
        i = argv.index('--target')
        target = argv[i + 1] if len(argv) > i + 1 else ''
        del argv[i:i + 2]
    if len(argv) < 2:
        print(__doc__); return 2
    url, outdir = argv[0], argv[1]
    probe_gate.configure(target)
    os.makedirs(outdir, exist_ok=True)
    jsdir = os.path.join(outdir, 'js')
    os.makedirs(jsdir, exist_ok=True)

    status, html, headers = fetch(url)
    if not html:
        print('HTML fetch failed:', headers.get('error', status)); return 1
    open(os.path.join(outdir, 'index.html'), 'wb').write(html)
    text = html.decode('utf-8', 'ignore')

    # 找 JS 引用
    srcs = re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', text, re.I)
    srcs += re.findall(r'<link[^>]+href=["\']([^"\']+\.js[^"\']*)["\']', text, re.I)
    apis, routes = set(), set()
    downloaded = 0
    for src in dict.fromkeys(srcs):
        if downloaded >= MAX_JS: break
        u = urljoin(url, src)
        st, body, _ = fetch(u)
        if st != 200 or not body: continue
        downloaded += 1
        name = hashlib.md5(u.encode()).hexdigest()[:12] + '.js'
        open(os.path.join(jsdir, name), 'wb').write(body)
        js = body.decode('utf-8', 'ignore')
        for pat in API_PATTERNS:
            for m in re.findall(pat, js):
                apis.add(m if m.startswith('/') else '/' + m.lstrip('/'))
        for pat in ROUTE_PATTERNS:
            for m in re.findall(pat, js):
                if len(m) < 120: routes.add(m)

    # 页面内联脚本也扫
    for pat in API_PATTERNS:
        for m in re.findall(pat, text):
            apis.add(m if m.startswith('/') else '/' + m.lstrip('/'))

    open(os.path.join(outdir, 'api_static.txt'), 'w', encoding='utf-8').write('\n'.join(sorted(apis)) + '\n')
    open(os.path.join(outdir, 'routes.txt'), 'w', encoding='utf-8').write('\n'.join(sorted(routes)) + '\n')
    summary = {'url': url, 'html_bytes': len(html), 'js_downloaded': downloaded,
               'apis': len(apis), 'routes': len(routes),
               'note': '静态层：无 HTTP method，无参数必填信息；需 Phase 3 运行时补全'}
    open(os.path.join(outdir, 'harvest_summary.json'), 'w', encoding='utf-8').write(
        json.dumps(summary, ensure_ascii=False, indent=2) + '\n')
    time.sleep(0.5)
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())
