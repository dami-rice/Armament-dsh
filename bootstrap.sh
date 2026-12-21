#!/usr/bin/env bash
# 冷启动：拉仓库 → 查环境 → 打印 STATE → 打印当前任务包 → 提示下一步
#
# 用法：
#   ./bootstrap.sh                       # 自动定位（已在仓库内则用当前，否则用默认目录）
#   ./bootstrap.sh /path/to/Armament-dsh # 指定仓库位置
#
# 幂等：重复执行不报错。认证走已配置的 SSH key，脚本内不含任何密钥。
set -euo pipefail

REPO_URL="https://github.com/dami-rice/Armament-dsh.git"
DEFAULT_DIR="${HOME}/.doubao/agent_mode/workspace/work/Armament-dsh"
MIN_PY_MINOR=8

die() { printf '\n[bootstrap] 失败：%s\n' "$1" >&2; exit 1; }
say() { printf '[bootstrap] %s\n' "$1"; }

# ---------- 1. 定位仓库 ----------
if [ -n "${1:-}" ]; then
  REPO_DIR="$1"
elif git -C "${PWD}" rev-parse --show-toplevel >/dev/null 2>&1; then
  REPO_DIR="$(git -C "${PWD}" rev-parse --show-toplevel)"
elif [ -d "${DEFAULT_DIR}/.git" ]; then
  REPO_DIR="$DEFAULT_DIR"
else
  REPO_DIR="$DEFAULT_DIR"
fi

# ---------- 2. 克隆或拉取 ----------
if [ -d "${REPO_DIR}/.git" ]; then
  say "仓库已存在：${REPO_DIR}"
  git -C "${REPO_DIR}" fetch --quiet origin \
    || die "git fetch 失败：检查网络，或 SSH key 是否已加到 GitHub（ssh -T git@github.com）"

  BRANCH="$(git -C "${REPO_DIR}" rev-parse --abbrev-ref HEAD)"
  if ! git -C "${REPO_DIR}" diff --quiet || ! git -C "${REPO_DIR}" diff --cached --quiet; then
    say "工作区有未提交改动，跳过快进合并（不会覆盖你的修改）"
  else
    git -C "${REPO_DIR}" merge --ff-only "origin/${BRANCH}" --quiet 2>/dev/null \
      || say "本地分支与 origin/${BRANCH} 已分叉，跳过快进（手动处理后再跑）"
  fi
else
  say "克隆到：${REPO_DIR}"
  mkdir -p "$(dirname "${REPO_DIR}")"
  git clone --quiet "${REPO_URL}" "${REPO_DIR}" \
    || die "git clone 失败：检查网络，或 SSH key 是否已加到 GitHub"
fi

cd "${REPO_DIR}"

# ---------- 3. 环境检查 ----------
command -v python3 >/dev/null 2>&1 || die "找不到 python3"
python3 -c "import sys; sys.exit(0 if sys.version_info >= (3,${MIN_PY_MINOR}) else 1)" \
  || die "需要 Python >= 3.${MIN_PY_MINOR}，当前 $(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')"
say "Python $(python3 -c 'import sys;print("%d.%d.%d"%sys.version_info[:3])') ／ 仓库 ${REPO_DIR}"

# 本项目零第三方依赖，只有标准库；这里只做提示，不装包
if [ -f requirements.txt ]; then
  say "发现 requirements.txt，如需安装请手动 pip install -r requirements.txt"
fi

# ---------- 4. 打印 STATE.md ----------
echo
echo "================= STATE.md ================="
if [ -f STATE.md ]; then
  cat STATE.md
else
  echo "(缺 STATE.md —— 说明这个仓库还没接入状态协议)"
fi
echo "============================================"

# ---------- 5. 提示下一步 ----------
echo
echo "下一步（照做，别跳步）："
echo "  1) 阅读 README.md / START_HERE.md / 使用说明.md"
echo "  2) 环境自检：python3 scripts/preflight.py && python3 scripts/selftest_gate.py"
echo "  3) 建 target 并 bootstrap：见 README.md「快速开始」"
echo "  4) 如需改动：更新文档与 STATE.md → git add -A → git commit → git push"
echo

VERSION="$(cat VERSION 2>/dev/null || echo unknown)"
HEAD_SHORT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
say "HEAD ${HEAD_SHORT}"
echo "冷启动完成，当前版本 ${VERSION}"
