#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""extract_route_map.py —— 路由表提取/规范化（recon-web Phase 1 辅助）。

参考模板：把 harvest_static.py 产出的 routes.txt 逐行解析，规范化成
包含 path / name / guess_type 的 JSON。纯本地文件操作，不发任何网络请求。

用法:
    python3 extract_route_map.py <routes.txt> <out.json>

guess_type 取值（按目标可改判定规则）：
    hash     —— #/xxx 形式的前端 hash 路由
    api      —— /api/... 或 .do/.json/.ashx 等接口形态
    page     —— .html/.aspx/.jsp 等静态/服务端页面
    dynamic  —— 含 {id}/:id 等占位符的动态路由
    spa      —— 其余看起来像前端路由的路径
"""
import sys
import re
import os
import json

# 按目标改：显式 path / name 赋值语句的提取正则
PATH_ASSIGN_RE = re.compile(r'\bpath\s*:\s*["\']([^"\']+)["\']', re.I)
NAME_ASSIGN_RE = re.compile(r'\bname\s*:\s*["\']([^"\']+)["\']', re.I)
PLACEHOLDER_RE = re.compile(r'\{[A-Za-z_][A-Za-z0-9_]*\}|:[A-Za-z_][A-Za-z0-9_]*')
API_EXT_RE = re.compile(r'\.(?:do|json|ashx|asmx|action|api)(?:[?#]|$)', re.I)
PAGE_EXT_RE = re.compile(r'\.(?:html?|aspx?|jsp|php)(?:[?#]|$)', re.I)


def parse_line(line):
    """解析一行；返回 (path, name) 或 None。"""
    s = line.strip()
    if not s:
        return None
    # 注释行跳过；但 #/foo 是合法 hash 路由，必须放行
    if s.startswith('#') and not s.startswith('#/'):
        return None

    name = None
    m_name = NAME_ASSIGN_RE.search(s)
    if m_name:
        name = m_name.group(1).strip()

    m_path = PATH_ASSIGN_RE.search(s)
    if m_path:
        path = m_path.group(1).strip()
    else:
        # 去掉行首行尾引号（仅当首尾成对时）
        if len(s) >= 2 and s[0] in ('"', "'") and s[-1] == s[0]:
            s = s[1:-1].strip()
        # 去掉行尾逗号（对象字面量拷贝场景）
        s = s.rstrip(',').strip()
        path = s
        if not path:
            return None

    # 去掉 query / fragment，但保留 hash 前缀（#/foo）
    if path.startswith('#/'):
        head = path.split('?', 1)[0]
        path = head
    else:
        path = path.split('?', 1)[0].split('#', 1)[0]
    path = path.strip()
    if not path:
        return None
    if not path.startswith('/') and not path.startswith('#/'):
        path = '/' + path

    if not name:
        segs = [x for x in re.split(r'[/#]', path) if x]
        name = segs[-1] if segs else '<root>'
        name = re.sub(PLACEHOLDER_RE, '', name) or '<dynamic>'
    return path, name


def guess_type(path):
    """按形态推断路由类型。"""
    if path.startswith('#/'):
        return 'hash'
    if PLACEHOLDER_RE.search(path):
        return 'dynamic'
    if path.lower().startswith('/api/') or API_EXT_RE.search(path):
        return 'api'
    if PAGE_EXT_RE.search(path):
        return 'page'
    return 'spa'


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        print('错误: 参数不足，用法: python3 extract_route_map.py <routes.txt> <out.json>',
              file=sys.stderr)
        return 2
    src, out = sys.argv[1], sys.argv[2]

    if not os.path.isfile(src):
        print('错误: 输入文件不存在: %s' % src, file=sys.stderr)
        return 1
    try:
        with open(src, encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
    except OSError as e:
        print('错误: 读取输入失败: %s' % e, file=sys.stderr)
        return 1

    routes = []
    seen = set()
    for line in lines:
        parsed = parse_line(line)
        if not parsed:
            continue
        path, name = parsed
        if path in seen:  # 去重，保持首次出现顺序
            continue
        seen.add(path)
        routes.append({'path': path, 'name': name, 'guess_type': guess_type(path)})

    summary = {}
    for r in routes:
        summary[r['guess_type']] = summary.get(r['guess_type'], 0) + 1

    result = {
        'meta': {
            'source': os.path.abspath(src),
            'route_count': len(routes),
            'note': 'guess_type 为启发式推断，仅供人工复核；纯本地解析，无网络请求',
        },
        'summary': summary,
        'routes': routes,
    }

    outdir = os.path.dirname(os.path.abspath(out))
    if outdir and not os.path.isdir(outdir):
        try:
            os.makedirs(outdir, exist_ok=True)
        except OSError as e:
            print('错误: 创建输出目录失败: %s' % e, file=sys.stderr)
            return 1
    try:
        with open(out, 'w', encoding='utf-8') as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
            f.write('\n')
    except OSError as e:
        print('错误: 写输出失败: %s' % e, file=sys.stderr)
        return 1

    print('完成: 路由 %d 条 -> %s' % (len(routes), out))
    print('分类: %s' % json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())
