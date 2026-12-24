#requires -Version 7.0
<#
.SYNOPSIS
  安装 DSH Armament portable 运行时（便携 bash + Python/mitmdump）。

.DESCRIPTION
  将 Git for Windows 的 bash/curl/coreutils 与一个带 PyYAML + mitmproxy 的 Python
  环境链接（junction）或复制到用户数据目录（默认 %USERPROFILE%\.dsh\armament\runtime\win32-x64），
  不需要管理员权限，也不会修改系统 PATH、注册表、PAC 或系统证书。

  默认优先复用本机已有的 Git for Windows 与已安装 mitmproxy 的 Python venv；
  找不到 venv 时才会在目标目录新建 venv 并 pip install（需要网络）。

.EXAMPLE
  pwsh -File .\scripts\install-portable-runtime.ps1

.EXAMPLE
  pwsh -File .\scripts\install-portable-runtime.ps1 -PythonRoot "D:\venvs\base" -Force
#>
param(
  [string]$TargetDir = (Join-Path $env:USERPROFILE '.dsh\armament\runtime\win32-x64'),
  [string]$GitRoot = '',
  [string]$PythonRoot = '',
  [string]$PythonExe = '',
  [ValidateSet('auto', 'junction', 'copy')]
  [string]$Mode = 'auto',
  [switch]$Force
)

$ErrorActionPreference = 'Stop'

function Write-Step([string]$Message) { Write-Host "==> $Message" }

function Test-GitRoot([string]$Path) {
  if (-not $Path) { return $false }
  $bash = @((Join-Path $Path 'bin\bash.exe'), (Join-Path $Path 'usr\bin\bash.exe')) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
  $curl = @((Join-Path $Path 'mingw64\bin\curl.exe'), (Join-Path $Path 'usr\bin\curl.exe')) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
  return [bool]($bash -and $curl)
}

function Find-GitRoot {
  $candidates = New-Object System.Collections.Generic.List[string]
  if ($GitRoot) { $candidates.Add($GitRoot) }
  if ($env:ARMAMENT_GIT_ROOT) { $candidates.Add($env:ARMAMENT_GIT_ROOT) }
  if ($env:USERPROFILE) { $candidates.Add((Join-Path $env:USERPROFILE '.qoder-cn\bin\git')) }
  $candidates.Add('C:\Program Files\Git')
  $candidates.Add('C:\Program Files (x86)\Git')
  $gitCmd = Get-Command git.exe -ErrorAction SilentlyContinue
  if ($gitCmd -and $gitCmd.Source) {
    $gitDir = Split-Path -Parent (Split-Path -Parent $gitCmd.Source)
    $candidates.Add($gitDir)
  }
  foreach ($c in $candidates) {
    if (Test-GitRoot $c) { return (Resolve-Path -LiteralPath $c).Path }
  }
  return $null
}

function Test-PythonRoot([string]$Path) {
  if (-not $Path) { return $false }
  $python = Join-Path $Path 'Scripts\python.exe'
  $mitmdump = Join-Path $Path 'Scripts\mitmdump.exe'
  if (-not (Test-Path -LiteralPath $python)) { return $false }
  if (-not (Test-Path -LiteralPath $mitmdump)) { return $false }
  try {
    & $python -c "import yaml, mitmproxy" *> $null
    return ($LASTEXITCODE -eq 0)
  } catch {
    return $false
  }
}

function Find-PythonRoot {
  $candidates = New-Object System.Collections.Generic.List[string]
  if ($PythonRoot) { $candidates.Add($PythonRoot) }
  if ($env:ARMAMENT_PYTHON_ROOT) { $candidates.Add($env:ARMAMENT_PYTHON_ROOT) }
  if ($PythonExe) {
    $exe = (Resolve-Path -LiteralPath $PythonExe -ErrorAction Stop).Path
    $candidates.Add((Split-Path -Parent (Split-Path -Parent $exe)))
  }
  # 本机已有的常见 venv 位置（不写死用户名）
  foreach ($base in @(
    (Join-Path $env:USERPROFILE 'Documents\pentest\venvs\base'),
    (Join-Path $env:USERPROFILE 'venvs\base'),
    (Join-Path $env:USERPROFILE '.venvs\base')
  )) {
    if ($base) { $candidates.Add($base) }
  }
  foreach ($c in $candidates) {
    if (Test-PythonRoot $c) { return (Resolve-Path -LiteralPath $c).Path }
  }
  return $null
}

function Remove-LinkOrDir([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return }
  $item = Get-Item -LiteralPath $Path -Force
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    # 只删链接本身，不触碰链接目标
    & cmd.exe /c rmdir "$Path" | Out-Null
    return
  }
  if ($Force) {
    Remove-Item -LiteralPath $Path -Recurse -Force
    return
  }
  throw "目标已存在且不是链接：$Path；如需覆盖请加 -Force"
}

function Install-Dir([string]$Source, [string]$Destination, [string]$Label, [string]$ResolvedMode) {
  if (Test-Path -LiteralPath $Destination) {
    $existing = Get-Item -LiteralPath $Destination -Force
    if ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint) {
      $target = @($existing.Target) | Select-Object -First 1
      if ($target -and ((Resolve-Path -LiteralPath $target -ErrorAction SilentlyContinue).Path -eq (Resolve-Path -LiteralPath $Source).Path)) {
        Write-Step "$Label 已链接到同一目录，跳过：$Destination"
        return
      }
    }
    Remove-LinkOrDir $Destination
  }
  if ($ResolvedMode -eq 'junction') {
    Write-Step "链接 $Label：$Destination -> $Source"
    New-Item -ItemType Junction -Path $Destination -Target $Source | Out-Null
  } else {
    Write-Step "复制 $Label：$Source -> $Destination"
    Copy-Item -LiteralPath $Source -Destination $Destination -Recurse -Force
  }
}

Write-Step "目标运行时目录：$TargetDir"
$parent = Split-Path -Parent $TargetDir
if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null

# 1) Git / bash / curl
$resolvedGit = if ($GitRoot) { (Resolve-Path -LiteralPath $GitRoot -ErrorAction Stop).Path } else { Find-GitRoot }
if (-not $resolvedGit -or -not (Test-GitRoot $resolvedGit)) {
  throw '未找到可用的 Git for Windows（需包含 bin\bash.exe 或 usr\bin\bash.exe，以及 mingw64\bin\curl.exe）。请安装 Git for Windows 或用 -GitRoot 指定目录。'
}
if (-not $Mode) { $Mode = 'auto' }
if ($Mode -eq 'auto') { $Mode = 'junction' }
Install-Dir $resolvedGit (Join-Path $TargetDir 'git') 'git' $Mode

# 2) Python + mitmdump
$targetPython = Join-Path $TargetDir 'python'
$resolvedPython = if ($PythonRoot) { (Resolve-Path -LiteralPath $PythonRoot -ErrorAction Stop).Path } else { Find-PythonRoot }
if ($resolvedPython -and (Test-PythonRoot $resolvedPython)) {
  Install-Dir $resolvedPython $targetPython 'python' $Mode
} else {
  Write-Step '未找到带 mitmproxy 的现成 Python 环境，将在目标目录创建 venv 并安装依赖（需要网络）...'
  $sysPython = $null
  if ($PythonExe) {
    $sysPython = (Resolve-Path -LiteralPath $PythonExe -ErrorAction Stop).Path
  } else {
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd) { $sysPython = $cmd.Source }
  }
  if (-not $sysPython) { throw '未找到 python.exe；请安装 Python 3.10+ 或通过 -PythonExe 指定。' }
  Remove-LinkOrDir $targetPython
  & $sysPython -m venv $targetPython
  if ($LASTEXITCODE -ne 0) { throw "创建 venv 失败：$targetPython" }
  $venvPython = Join-Path $targetPython 'Scripts\python.exe'
  & $venvPython -m pip install --upgrade pip
  if ($LASTEXITCODE -ne 0) { throw 'pip 升级失败' }
  & $venvPython -m pip install --upgrade PyYAML mitmproxy
  if ($LASTEXITCODE -ne 0) { throw 'pip 安装 PyYAML/mitmproxy 失败' }
}

# 3) 校验
$bash = @((Join-Path $TargetDir 'git\bin\bash.exe'), (Join-Path $TargetDir 'git\usr\bin\bash.exe')) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
$curl = @((Join-Path $TargetDir 'git\mingw64\bin\curl.exe'), (Join-Path $TargetDir 'git\usr\bin\curl.exe')) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
$python = Join-Path $targetPython 'Scripts\python.exe'
$mitmdump = Join-Path $targetPython 'Scripts\mitmdump.exe'
if (-not $bash) { throw '运行时缺少 bash.exe' }
if (-not $curl) { throw '运行时缺少 curl.exe' }
if (-not (Test-Path -LiteralPath $python)) { throw '运行时缺少 python.exe' }
if (-not (Test-Path -LiteralPath $mitmdump)) { throw '运行时缺少 mitmdump.exe' }

$bashVersion = (& $bash --login -c 'bash --version | head -n 1; command -v curl; curl --version | head -n 1') -join ' | '
if ($LASTEXITCODE -ne 0) { throw "便携 bash 自检失败：$bashVersion" }
& $python -c "import yaml, mitmproxy; print('python-ok')" | Out-Null
if ($LASTEXITCODE -ne 0) { throw '便携 Python 无法导入 yaml/mitmproxy' }
$mitmVersion = (& $mitmdump --version 2>&1 | Select-Object -First 1)
if ($LASTEXITCODE -ne 0) { throw "mitmdump 自检失败：$mitmVersion" }

$manifest = [ordered]@{
  schema = 1
  platform = 'win32-x64'
  installed_at = (Get-Date).ToUniversalTime().ToString('o')
  link_mode = $Mode
  git_root = $resolvedGit
  python_root = if ($resolvedPython) { $resolvedPython } else { $targetPython }
  bash = $bash
  curl = $curl
  python = $python
  mitmdump = $mitmdump
  versions = [ordered]@{
    bash = $bashVersion
    mitmdump = "$mitmVersion".Trim()
  }
}
$manifestPath = Join-Path $TargetDir 'runtime.json'
$manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestPath -Encoding utf8

Write-Step 'portable 运行时安装完成：'
Write-Host "  bash    : $bash"
Write-Host "  curl    : $curl"
Write-Host "  python  : $python"
Write-Host "  mitmdump: $mitmdump"
Write-Host "  清单    : $manifestPath"
Write-Host ''
Write-Host '下一步：在 DSH 中重载 armament 插件；Worker 将自动使用 armament_exec（portable 后端）。'