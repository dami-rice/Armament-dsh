#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""spider_mpa.py —— MPA（多页面应用）同源串行爬取（recon-web Phase 1 辅助）。

参考模板：只抓同源 HTML 页面，串行 + 最小间隔限速，不并发、不越界。
用法:
    python3 spider_mpa.py <url> <outdir> [--max-pages 40] [--min-gap 1.0]

产出:
    outdir/urls.txt   发现的同源页面 URL（一行一个，去重排序）
    outdir/pages/     每个页面按 md5(url) 落盘的原始 HTML

铁律：
    1. 只跟同源（scheme + netloc 完全一致），外链只记录不抓取；
    2. 串行请求，两次请求之间至少 min-gap 秒，禁止并发；
    3. 非 HTML 资源（图片/压缩包/媒体等）直接跳过，避免跑飞。
"""
import sys
import re
import os
import ssl
import time
import hashlib
import argparse
import urllib.request
import urllib.error

sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[2] / '_shared'))
import probe_gate  # noqa: E402  唯一出网通道（项目 mproxy 旁路）
from urllib.parse import urljoin, urlparse, urldefrag

HEAD = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}

# 按目标改：明确不抓取的非 HTML 后缀（大小写不敏感）
SKIP_EXT = re.compile(
    r'\.(?:js|css|png|jpe?g|gif|svg|ico|webp|bmp|pdf|doc|docx|xls|xlsx|'
    r'ppt|pptx|zip|tar|gz|rar|7z|mp3|mp4|avi|mov|woff2?|ttf|eot|map|'
    r'json|xml|txt|csv)(?:[?#]|$)', re.I)

# 只处理这些 scheme，其余（mailto/tel/javascript/data 等）一律忽略
ALLOWED_SCHEMES = ('http', 'https')

# 从 HTML 中提取超链接；覆盖单双引号与无引号写法
HREF_RE = re.compile(r'<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))', re.I)


def normalize(url, base):
    """把相对 URL 绝对化，去掉 fragment，并做同源判断前的清洗。"""
    if not url:
        return None
    url = url.strip()
    if not url or url.startswith('#'):
        return None
    low = url.lower()
    if low.startswith(('javascript:', 'mailto:', 'tel:', 'data:', 'blob:', 'about:')):
        return None
    full = urldefrag(urljoin(base, url))[0]
    p = urlparse(full)
    if p.scheme.lower() not in ALLOWED_SCHEMES:
        return None
    # 去掉默认端口造成的"伪跨域"（如 :80 / :443）
    netloc = p.netloc.lower()
    if (p.scheme.lower() == 'http' and netloc.endswith(':80')) or \
       (p.scheme.lower() == 'https' and netloc.endswith(':443')):
        netloc = netloc.rsplit(':', 1)[0]
    return p.scheme.lower() + '://' + netloc + p.path + (('?' + p.query) if p.query else '')


def same_origin(url, origin):
    """严格同源：scheme + netloc 完全一致（origin 已由 normalize 规范化）。"""
    p = urlparse(url)
    netloc = p.netloc.lower()
    if (p.scheme.lower() == 'http' and netloc.endswith(':80')) or \
       (p.scheme.lower() == 'https' and netloc.endswith(':443')):
        netloc = netloc.rsplit(':', 1)[0]
    return (p.scheme.lower() + '://' + netloc) == origin


def fetch(url, timeout=12):
    """单次抓取；经 probe_gate 出网，返回 (状态码或 None, body, headers/error)。"""
    try:
        r = probe_gate.fetch(url, 'GET', headers=HEAD, timeout=timeout)
        return r.status, r.read(), dict(r.headers)
    except Exception as e:
        return None, b'', {'error': str(e)[:120]}


def extract_hrefs(html_bytes):
    """从 HTML 字节中提取 href；返回去重后的原始字符串列表。"""
    text = html_bytes.decode('utf-8', 'ignore')
    found = []
    for m in HREF_RE.finditer(text):
        value = next((g for g in m.groups() if g is not None), '')
        if value:
            found.append(value)
    return list(dict.fromkeys(found))


def main():
    ap = argparse.ArgumentParser(description='MPA 同源串行爬虫（限速、不并发）')
    ap.add_argument('url', help='起始 URL')
    ap.add_argument('outdir', help='输出目录')
    ap.add_argument('--target', default='', help='框架 target 目录（也可用 APF_TARGET）')
    ap.add_argument('--max-pages', type=int, default=40, help='最多抓取页面数（默认 40）')
    ap.add_argument('--min-gap', type=float, default=1.0, help='两次请求最小间隔秒（默认 1.0）')
    args = ap.parse_args()
    probe_gate.configure(args.target)

    if args.max_pages < 1:
        print('错误: --max-pages 必须 >= 1', file=sys.stderr)
        return 2
    if args.min_gap < 0:
        print('错误: --min-gap 不能为负数', file=sys.stderr)
        return 2

    start = normalize(args.url, args.url)
    if not start:
        print('错误: 起始 URL 非法或 scheme 不受支持: %s' % args.url, file=sys.stderr)
        return 2
    origin = '/'.join(start.split('/')[:3])  # scheme://netloc

    outdir = args.outdir
    pagesdir = os.path.join(outdir, 'pages')
    os.makedirs(pagesdir, exist_ok=True)

    visited = set()      # 已抓取的规范化 URL
    discovered = set()   # 已发现的全部同源 URL（含未抓取的）
    queue = [start]
    last_request_ts = 0.0
    skipped_external = 0

    while queue and len(visited) < args.max_pages:
        cur = queue.pop(0)
        if cur in visited:
            continue

        # 串行限速：不足 min-gap 则睡眠补齐
        wait = args.min_gap - (time.time() - last_request_ts)
        if wait > 0:
            time.sleep(wait)
        last_request_ts = time.time()

        status, body, meta = fetch(cur)
        if body and status == 200:
            visited.add(cur)
            discovered.add(cur)
            name = hashlib.md5(cur.encode('utf-8')).hexdigest()[:12] + '.html'
            try:
                with open(os.path.join(pagesdir, name), 'wb') as f:
                    f.write(body)
            except OSError as e:
                print('警告: 写页面失败 %s: %s' % (name, e), file=sys.stderr)
            # 只解析 HTML，避免对二进制误判
            ctype = str(meta.get('Content-Type', '')).lower()
            if 'html' in ctype or body.lstrip()[:1] in (b'<', b'\xef', b'\n', b'\r'):
                for href in extract_hrefs(body):
                    nxt = normalize(href, cur)
                    if not nxt or SKIP_EXT.search(urlparse(nxt).path):
                        continue
                    if not same_origin(nxt, origin):
                        skipped_external += 1  # 外链只计数，不抓取
                        continue
                    discovered.add(nxt)
                    if nxt not in visited and nxt not in queue:
                        queue.append(nxt)
        else:
            print('警告: 抓取失败 [%s] %s -> %s' %
                  (status, cur, meta.get('error', '')), file=sys.stderr)

    # 落盘：urls.txt 只含同源已发现 URL，排序保证可复现
    urls_path = os.path.join(outdir, 'urls.txt')
    try:
        with open(urls_path, 'w', encoding='utf-8') as f:
            for u in sorted(discovered):
                f.write(u + '\n')
    except OSError as e:
        print('错误: 写 urls.txt 失败: %s' % e, file=sys.stderr)
        return 1

    print('完成: 已抓取 %d 页, 发现同源 URL %d 条, 跳过外链 %d 条' %
          (len(visited), len(discovered), skipped_external))
    print('输出: %s' % urls_path)
    if not visited:
        print('错误: 所有页面均未成功获取 HTTP 200 响应（可能是 mproxy/代理通道失败），按失败非零退出', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
