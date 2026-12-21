#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build_perm_tree.py —— 权限树还原辅助（recon-web Phase 2）。

参考模板：把 harvest_static.py 产出的 api_static.txt 路径列表，按路径分段
聚类成「模块 -> 子资源」树状 JSON，并标注哪些模块只暴露了
bootstrap/locale 级 API（这类模块通常还有更深的 module 级接口没挖到）。

用法:
    python3 build_perm_tree.py <api_static.txt> <out.json>

判定逻辑（可改常量）：
    - 去掉 /api、/v1、/v2 等版本前缀后，首段作为「模块」；
    - 命中 INFRA_KEYWORDS 的路径段视为 bootstrap/locale 级（基础设施）；
    - 一个模块若所有路径都是基础设施级、没有任何业务级路径，
      则标记 only_infra=true 并给出继续挖掘提示。
"""
import sys
import re
import os
import json

# 按目标改：版本/网关前缀，聚类前先剥离，避免所有路径挤到 "api" 模块
PREFIX_SEGMENTS = {'api', 'api2', 'openapi', 'gateway', 'rest', 'services'}

# 按目标改：基础设施级关键字（bootstrap / locale / 配置字典等）
BOOTSTRAP_KEYWORDS = {
    'bootstrap', 'boot', 'init', 'initialize', 'config', 'configuration',
    'setting', 'settings', 'metadata', 'meta', 'sysconfig', 'systemconfig',
    'auth', 'login', 'logout', 'oauth', 'sso', 'session', 'token',
}
LOCALE_KEYWORDS = {
    'locale', 'i18n', 'lang', 'language', 'translation', 'translate',
    'dict', 'dictionary', 'messages', 'resources',
}
INFRA_KEYWORDS = BOOTSTRAP_KEYWORDS | LOCALE_KEYWORDS

# 按目标改：形如纯数字 / UUID / 长十六进制的段统一折叠成 {id}，防止树爆炸
ID_LIKE_RE = re.compile(
    r'^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|'
    r'[0-9a-f]{16,})$', re.I)


def clean_path(line):
    """清洗单行路径：去注释、去空白、去 query/fragment、补前导斜杠。"""
    s = line.strip()
    if not s or s.startswith('#'):
        return None
    # 允许输入是带引号的字符串（例如从 JS 直接拷贝）
    s = s.strip('"\'')
    s = s.split('#', 1)[0].split('?', 1)[0].strip()
    if not s.startswith('/'):
        s = '/' + s
    if s == '/':
        return None
    return s


def normalize_segments(path):
    """拆段并折叠动态 ID；返回清洗后的段列表。"""
    segs = [seg for seg in path.split('/') if seg]
    out = []
    for seg in segs:
        if ID_LIKE_RE.match(seg):
            out.append('{id}')
        else:
            out.append(seg)
    return out


def strip_prefixes(segs):
    """剥离开头的版本/网关前缀（如 api、v1、v2）。"""
    i = 0
    while i < len(segs):
        low = segs[i].lower()
        if low in PREFIX_SEGMENTS or re.fullmatch(r'v\d+(?:\.\d+)?', low):
            i += 1
        else:
            break
    return segs[i:] or segs


def classify(segs):
    """返回该路径的基础设施类型：bootstrap / locale / None(业务级)。"""
    low = [s.lower() for s in segs]
    if any(s in BOOTSTRAP_KEYWORDS for s in low):
        return 'bootstrap'
    if any(s in LOCALE_KEYWORDS for s in low):
        return 'locale'
    return None


def insert_path(root, segs, raw_path, kind):
    """把一条路径插入树；节点记录命中次数与该层级的分类计数。"""
    node = root
    node['path_count'] += 1
    if kind:
        node['levels'][kind] += 1
    else:
        node['levels']['business'] += 1
    node.setdefault('_paths', []).append(raw_path)
    for seg in segs:
        children = node['children']
        if seg not in children:
            children[seg] = {
                'name': seg,
                'path_count': 0,
                'children': {},
                'levels': {'bootstrap': 0, 'locale': 0, 'business': 0},
            }
        node = children[seg]
        node['path_count'] += 1
        if kind:
            node['levels'][kind] += 1
        else:
            node['levels']['business'] += 1
    return node


def strip_internal(node):
    """递归删除内部辅助字段 _paths，并稳定排序子节点键。"""
    node.pop('_paths', None)
    if node['children']:
        node['children'] = {k: strip_internal(node['children'][k])
                            for k in sorted(node['children'])}


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        print('错误: 参数不足，用法: python3 build_perm_tree.py <api_static.txt> <out.json>',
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

    modules = {}
    total = 0
    for line in lines:
        path = clean_path(line)
        if not path:
            continue
        total += 1
        segs = strip_prefixes(normalize_segments(path))
        if not segs:
            continue
        module = segs[0]
        child_segs = segs[1:] or ['<root>']
        kind = classify(segs)
        if module not in modules:
            modules[module] = {
                'name': module,
                'path_count': 0,
                'children': {},
                'levels': {'bootstrap': 0, 'locale': 0, 'business': 0},
            }
        mod = modules[module]
        mod['path_count'] += 1
        if kind:
            mod['levels'][kind] += 1
        else:
            mod['levels']['business'] += 1
        insert_path(mod, child_segs, path, kind)

    infra_only = []
    for name, mod in modules.items():
        # 只有 bootstrap/locale、没有任何业务级路径 => 需要继续挖 module 级
        mod['only_infra'] = bool(mod['path_count']) and mod['levels']['business'] == 0
        if mod['only_infra']:
            infra_only.append(name)
            mod['hint'] = ('该模块只发现 bootstrap/locale 级 API，未发现业务级 module API；'
                           '建议继续在运行时/深层路径挖掘该模块的 module 级接口。')
        strip_internal(mod)

    result = {
        'meta': {
            'source': os.path.abspath(src),
            'total_paths': total,
            'module_count': len(modules),
            'infra_only_count': len(infra_only),
            'note': ('静态层产物，无 HTTP method/参数信息; '
                     'only_infra=true 表示需要继续挖 module 级 API'),
        },
        'modules': {k: modules[k] for k in sorted(modules)},
        'infra_only_modules': sorted(infra_only),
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

    print('完成: 路径 %d 条, 模块 %d 个, 仅基础设施级模块 %d 个 -> %s' %
          (total, len(modules), len(infra_only), out))
    if infra_only:
        print('待深挖模块: %s' % ', '.join(sorted(infra_only)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
