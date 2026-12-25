#requires -Version 7.0
<#
.SYNOPSIS
  安装 DSH Armament 便携运行时（便携 bash/MinGit + 独立嵌入式 Python + 锁定 mitmproxy/PyYAML）。

.DESCRIPTION
  默认 -Mode embedded：从 python.org 官方 Embeddable 固定版本 URL（https://www.python.org/ftp/python/）
  与官方 MinGit release zip 下载安装包，经 scripts/runtime-lock.json 中的真实 SHA256 校验后解压到
  目标运行时根目录（默认 %USERPROFILE%\.dsh\armament\runtime\win32-x64），并用 get-pip.py 引导 pip
  后严格按 requirements-lock.txt 安装依赖（--no-input --disable-pip-version-check，绝不浮动升级）。
  安装完成后自动做 bash/python/mitmdump 三项自检，全部通过才写 runtime-manifest.json 成功标记。

  -Mode junction 仅作本机开发加速选项（junction 模式引用本机已有 Python/Git，不可直接拷到其它机器使用）。
  已废弃并拒绝裸 venv copy 模式（pyvenv.cfg 的 home 绝对路径跨机必失效）。

.EXAMPLE
  pwsh -File .\scripts\install-portable-runtime.ps1

.EXAMPLE
  pwsh -File .\scripts\install-portable-runtime.ps1 -Mode junction -PythonPath "C:\venv\Scripts\python.exe"

.EXAMPLE
  . .\scripts\install-portable-runtime.ps1 -FunctionsOnly   # 仅加载函数供测试/调用方点源使用
#>
param(
  [string]$TargetDir = (Join-Path $env:USERPROFILE '.dsh\armament\runtime\win32-x64'),
  [string]$GitRoot = '',
  [string]$PythonRoot = '',
  [string]$PythonExe = '',
  [string]$PythonPath = '',
  [ValidateSet('embedded', 'junction')]
  [string]$Mode = 'embedded',
  [string]$LockFile = '',
  [string]$RequirementsLock = '',
  [switch]$Force,
  [Alias('RunFunctionsOnly')]
  [switch]$FunctionsOnly
)

$ErrorActionPreference = 'Stop'
if (-not $LockFile) { $LockFile = Join-Path $PSScriptRoot 'runtime-lock.json' }
if (-not $RequirementsLock) { $RequirementsLock = Join-Path (Split-Path -Parent $PSScriptRoot) 'requirements-lock.txt' }

function Write-Step([string]$Message) { Write-Host "==> $Message" }

function Assert-FileSha256 {
  param(
    [Parameter(Mandatory = $true)][string]$Path,
    [Parameter(Mandatory = $true)][string]$ExpectedSha256
  )
  if (-not (Test-Path -LiteralPath $Path)) { throw "SHA256 校验失败，文件不存在：$Path" }
  $expected = $ExpectedSha256.Trim().ToLowerInvariant()
  if ($expected -notmatch '^[0-9a-f]{64}$') { throw "SHA256 期望值格式非法（须 64 位十六进制）：$ExpectedSha256" }
  $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne $expected) {
    throw "SHA256 校验不匹配：$Path（期望 $expected，实得 $actual）。拒绝使用未校验通过的安装包。"
  }
  return $true
}

function Write-RuntimeSuccessManifest {
  param(
    [Parameter(Mandatory = $true)][string]$TargetDir,
    [Parameter(Mandatory = $true)][hashtable]$Checks,
    [string]$LinkMode = 'embedded',
    [hashtable]$Extra = $null
  )
  $manifestPath = Join-Path $TargetDir 'runtime-manifest.json'
  $allOk = [bool]($Checks['bash'] -eq $true -and $Checks['python'] -eq $true -and $Checks['mitmdump'] -eq $true)
  if (-not $allOk) {
    if (Test-Path -LiteralPath $manifestPath) {
      Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue
    }
    return $false
  }
  $payload = [ordered]@{
    schema = 'apf-portable-runtime-manifest/v1'
    platform = 'win32-x64'
    installed_at = (Get-Date).ToUniversalTime().ToString('o')
    link_mode = $LinkMode
    checks = [ordered]@{
      bash = [bool]$Checks['bash']
      python = [bool]$Checks['python']
      mitmdump = [bool]$Checks['mitmdump']
    }
  }
  if ($Extra) {
    foreach ($key in $Extra.Keys) { $payload[$key] = $Extra[$key] }
  }
  New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
  $tmp = "$manifestPath.tmp-$PID"
  try {
    $payload | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $tmp -Encoding utf8
    Move-Item -LiteralPath $tmp -Destination $manifestPath -Force
  } finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
  }
  return $true
}

function Copy-VenvMode {
  param([string]$Source = '', [string]$Destination = '')
  throw '裸 venv copy 模式已废弃并拒绝：pyvenv.cfg 中的 home 绝对路径在其它机器上必失效。请使用默认 -Mode embedded（独立嵌入式 Python）或 -Mode junction（仅本机开发引用）。'
}

function Test-GitRoot([string]$Path) {
  if (-not $Path) { return $false }
  $bash = @((Join-Path $Path 'bin\bash.exe'), (Join-Path $Path 'usr\bin\bash.exe')) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
  $curl = @((Join-Path $Path 'mingw64\bin\curl.exe'), (Join-Path $Path 'usr\bin\curl.exe'), (Join-Path $Path 'bin\curl.exe')) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
  return [bool]($bash -and $curl)
}

function Find-GitRoot {
  param([string]$ExplicitGitRoot = '', [string]$PreferredGitRoot = '')
  $candidates = New-Object System.Collections.Generic.List[string]
  foreach ($c in @(
    $PreferredGitRoot,
    $ExplicitGitRoot,
    $GitRoot,
    $env:ARMAMENT_GIT_ROOT,
    (Join-Path $TargetDir 'git'),
    'C:\Program Files\Git',
    'C:\Program Files (x86)\Git'
  )) { if ($c) { $candidates.Add([string]$c) } }
  $gitCmd = Get-Command git.exe -ErrorAction SilentlyContinue
  if ($gitCmd -and $gitCmd.Source) {
    $candidates.Add((Split-Path -Parent (Split-Path -Parent $gitCmd.Source)))
  }
  foreach ($c in $candidates) {
    if (Test-GitRoot $c) { return (Resolve-Path -LiteralPath $c).Path }
  }
  return $null
}

function Find-PythonRoot {
  param([string]$PreferredPythonRoot = '')
  $candidates = New-Object System.Collections.Generic.List[string]
  foreach ($p in @($PythonPath, $PythonExe, $env:ARMAMENT_PYTHON, $env:APF_PYTHON)) {
    if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) {
      $parent = Split-Path -Parent $p
      $candidates.Add($parent)
      if ((Split-Path -Leaf $parent) -eq 'Scripts') { $candidates.Add((Split-Path -Parent $parent)) }
    } elseif ($p -and (Test-Path -LiteralPath $p -PathType Container)) {
      $candidates.Add($p)
    }
  }
  foreach ($r in @($PreferredPythonRoot, $PythonRoot, $env:ARMAMENT_PYTHON_ROOT, (Join-Path $TargetDir 'python'))) {
    if ($r) { $candidates.Add([string]$r) }
  }
  # 系统 py launcher（不写死任何个人目录）
  $pyLauncher = Get-Command py.exe -ErrorAction SilentlyContinue
  if ($pyLauncher) {
    try {
      $exe = (& py -3 -c "import sys; print(sys.executable)" 2>$null | Select-Object -First 1)
      if ($exe) { $candidates.Add((Split-Path -Parent "$exe".Trim())) }
    } catch {}
  }
  foreach ($c in $candidates) {
    foreach ($layout in @('Scripts\python.exe', 'python.exe', 'bin\python3')) {
      if (Test-Path -LiteralPath (Join-Path $c $layout)) { return (Resolve-Path -LiteralPath $c).Path }
    }
  }
  return $null
}

function Remove-LinkOrDir([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return }
  $item = Get-Item -LiteralPath $Path -Force
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    & cmd.exe /c rmdir "$Path" | Out-Null
    return
  }
  Remove-Item -LiteralPath $Path -Recurse -Force
}

function Invoke-LockedDownload {
  param([string]$Url, [string]$Destination, [string]$Sha256, [string[]]$MirrorUrls = @())
  # 镜像字节与官方文件 SHA256 完全一致，优先尝试可达镜像，失败回退官方 URL；每次落盘都强制校验 SHA256。
  $candidates = @()
  foreach ($m in $MirrorUrls) { if ($m) { $candidates += [string]$m } }
  $candidates += [string]$Url
  $lastErr = $null
  foreach ($u in $candidates) {
    try {
      Write-Step "下载：$u"
      Invoke-WebRequest -Uri $u -OutFile $Destination -UseBasicParsing -TimeoutSec 45
      Assert-FileSha256 -Path $Destination -ExpectedSha256 $Sha256 | Out-Null
      return
    } catch {
      $lastErr = $_
      Write-Warning "下载源失败（尝试下一源）：$u -> $($_.Exception.Message)"
    }
  }
  throw "所有下载源均失败或 SHA256 校验未通过：$($candidates -join ' | ')；最后错误：$lastErr"
}

function Copy-DirContents([string]$Source, [string]$Destination) {
  New-Item -ItemType Directory -Force -Path $Destination | Out-Null
  Get-ChildItem -LiteralPath $Source -Force | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $Destination -Recurse -Force
  }
}

function New-DirJunction([string]$Source, [string]$Destination) {
  if (Test-Path -LiteralPath $Destination) { Remove-LinkOrDir $Destination }
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Destination) | Out-Null
  New-Item -ItemType Junction -Path $Destination -Target $Source | Out-Null
}

function Test-RuntimeSelfChecks([string]$RootDir) {
  $bash = @((Join-Path $RootDir 'git\bin\bash.exe'), (Join-Path $RootDir 'git\usr\bin\bash.exe')) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
  $pyRoot = Join-Path $RootDir 'python'
  $python = @((Join-Path $pyRoot 'Scripts\python.exe'), (Join-Path $pyRoot 'python.exe')) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
  $mitmdump = @((Join-Path $pyRoot 'Scripts\mitmdump.exe'), (Join-Path $pyRoot 'mitmdump.exe')) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1

  $bashOk = $false
  $pythonOk = $false
  $mitmOk = $false
  if ($bash) {
    & $bash -c 'bash --version >/dev/null 2>&1' *> $null
    $bashOk = ($LASTEXITCODE -eq 0)
  }
  if ($python) {
    & $python -B -c "import yaml, mitmproxy" *> $null
    $pythonOk = ($LASTEXITCODE -eq 0)
  }
  if ($mitmdump) {
    & $mitmdump --version *> $null
    $mitmOk = ($LASTEXITCODE -eq 0)
  }
  return [ordered]@{
    bash = $bashOk; python = $pythonOk; mitmdump = $mitmOk
    paths = [ordered]@{ bash = $bash; python = $python; mitmdump = $mitmdump }
  }
}

function Write-CompatRuntimeJson([string]$RootDir, [string]$LinkMode, [System.Collections.IDictionary]$Data) {
  $paths = if ($Data -and $Data.Contains('paths') -and $Data['paths']) { $Data['paths'] } else { $Data }
  $manifest = [ordered]@{
    schema = 1
    platform = 'win32-x64'
    installed_at = (Get-Date).ToUniversalTime().ToString('o')
    link_mode = $LinkMode
    bash = $paths.bash
    python = $paths.python
    mitmdump = $paths.mitmdump
  }
  $manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $RootDir 'runtime.json') -Encoding utf8
}

function Invoke-PortableRuntimeInstall {
  $lock = Get-Content -LiteralPath $LockFile -Raw -Encoding utf8 | ConvertFrom-Json
  $reqLock = (Resolve-Path -LiteralPath $RequirementsLock -ErrorAction Stop).Path
  Write-Step "安装模式：$Mode；目标运行时目录：$TargetDir"

  if ($Mode -eq 'junction') {
    $warn = 'junction 模式引用本机已有 Python/Git，不可直接拷到其它机器使用'
    Write-Warning $warn
    Write-Host "警告：$warn"
    $resolvedGit = Find-GitRoot -ExplicitGitRoot $GitRoot -PreferredGitRoot (Join-Path $TargetDir 'git')
    if (-not $resolvedGit) { throw 'junction 模式未找到可用 Git 根目录，请用 -GitRoot 指定' }
    $resolvedPy = Find-PythonRoot -PreferredPythonRoot $PythonRoot
    if (-not $resolvedPy) { throw 'junction 模式未找到可用 Python 根目录，请用 -PythonPath 或 -PythonRoot 指定' }
    New-DirJunction $resolvedGit (Join-Path $TargetDir 'git')
    New-DirJunction $resolvedPy (Join-Path $TargetDir 'python')
    $checks = Test-RuntimeSelfChecks $TargetDir
    $extra = @{ bash = $checks.paths.bash; python = $checks.paths.python; mitmdump = $checks.paths.mitmdump; git_root = $resolvedGit; python_root = $resolvedPy }
    $ok = Write-RuntimeSuccessManifest -TargetDir $TargetDir -Checks @{ bash = $checks.bash; python = $checks.python; mitmdump = $checks.mitmdump } -LinkMode $Mode -Extra $extra
    if (-not $ok) { throw 'junction 运行时三项自检未全部通过，未写入 runtime-manifest.json 成功标记' }
    Write-CompatRuntimeJson $TargetDir $Mode $checks
    Write-Step 'junction 模式安装完成（仅限本机使用）。'
    return
  }

  # 默认 embedded：独立嵌入式 Python + MinGit 完整解包到 TargetDir，拷走即可用
  $tmpWork = Join-Path ([System.IO.Path]::GetTempPath()) ('apf-rt-install-' + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Force -Path $tmpWork | Out-Null
  try {
    New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null

    # 1) MinGit -> $TargetDir\git
    $targetGit = Join-Path $TargetDir 'git'
    $explicitGit = if ($GitRoot) { $GitRoot } else { '' }
    if ($explicitGit -and (Test-GitRoot $explicitGit)) {
      Write-Step "使用显式指定 GitRoot 复制：$explicitGit"
      if (Test-Path -LiteralPath $targetGit) { Remove-LinkOrDir $targetGit }
      Copy-DirContents $explicitGit $targetGit
    } else {
      Write-Step '安装 MinGit 便携包...'
      $gitZip = Join-Path $tmpWork 'MinGit.zip'
      $mingitMirrors = @($lock.mingit.mirror_urls | ForEach-Object { [string]$_ })
      Invoke-LockedDownload -Url ([string]$lock.mingit.url) -Destination $gitZip -Sha256 ([string]$lock.mingit.sha256) -MirrorUrls $mingitMirrors
      if (Test-Path -LiteralPath $targetGit) { Remove-LinkOrDir $targetGit }
      New-Item -ItemType Directory -Force -Path $targetGit | Out-Null
      Expand-Archive -LiteralPath $gitZip -DestinationPath $targetGit -Force
    }

    # 2) Python Embeddable -> $TargetDir\python
    Write-Step '安装官方嵌入式 Python（python.org Embeddable）...'
    $targetPython = Join-Path $TargetDir 'python'
    if (Test-Path -LiteralPath $targetPython) { Remove-LinkOrDir $targetPython }
    $pyZip = Join-Path $tmpWork 'python-embed.zip'
    $pyMirrors = @($lock.python.mirror_urls | ForEach-Object { [string]$_ })
    Invoke-LockedDownload -Url ([string]$lock.python.url) -Destination $pyZip -Sha256 ([string]$lock.python.sha256) -MirrorUrls $pyMirrors
    New-Item -ItemType Directory -Force -Path $targetPython | Out-Null
    Expand-Archive -LiteralPath $pyZip -DestinationPath $targetPython -Force

    # 启用 site-packages 以便 pip 与 mitmproxy 正常加载（嵌入式默认禁用 site）
    $pthFile = Get-ChildItem -LiteralPath $targetPython -Filter 'python*._pth' -File | Select-Object -First 1
    $pyZipNames = @(Get-ChildItem -LiteralPath $targetPython -Filter 'python*.zip' -File | ForEach-Object { $_.Name })
    $pthLines = @()
    if ($pyZipNames.Count -gt 0) { $pthLines += $pyZipNames[0] }
    $pthLines += @('.', 'Lib\site-packages', 'import site')
    if ($pthFile) {
      Set-Content -LiteralPath $pthFile.FullName -Value ($pthLines -join "`r`n") -Encoding ascii
    } else {
      Set-Content -LiteralPath (Join-Path $targetPython 'python312._pth') -Value ($pthLines -join "`r`n") -Encoding ascii
    }

    $embedPython = Join-Path $targetPython 'python.exe'
    if (-not (Test-Path -LiteralPath $embedPython)) { throw "嵌入式 Python 解压后缺少 python.exe：$embedPython" }

    # 3) get-pip.py 引导 pip（固定 SHA256 校验）并按 requirements-lock.txt 安装精确锁定依赖
    $getPipPath = Join-Path $tmpWork 'get-pip.py'
    $getPipMirrors = @($lock.get_pip.mirror_urls | ForEach-Object { [string]$_ })
    $getPipUrl = if ($lock.get_pip.immutable_source_url) { [string]$lock.get_pip.immutable_source_url } else { [string]$lock.get_pip.url }
    Invoke-LockedDownload -Url $getPipUrl -Destination $getPipPath -Sha256 ([string]$lock.get_pip.sha256) -MirrorUrls $getPipMirrors
    Write-Step '引导 pip 并安装 requirements-lock.txt 锁定依赖（--no-input --disable-pip-version-check）...'
    & $embedPython -B $getPipPath --no-input --disable-pip-version-check --no-warn-script-location
    if ($LASTEXITCODE -ne 0) { throw "get-pip.py 引导失败（退出码 $LASTEXITCODE）" }
    & $embedPython -B -m pip install --disable-pip-version-check --no-input --no-warn-script-location -r $reqLock
    if ($LASTEXITCODE -ne 0) { throw "pip 安装 requirements-lock.txt 失败（退出码 $LASTEXITCODE）" }

    # 4) 三项自检：bash --version / python import / mitmdump --version 全部返回 0 才写 runtime-manifest.json
    $checks = Test-RuntimeSelfChecks $TargetDir
    $extra = @{ bash = $checks.paths.bash; python = $checks.paths.python; mitmdump = $checks.paths.mitmdump; requirements_lock = $reqLock }
    $ok = Write-RuntimeSuccessManifest -TargetDir $TargetDir -Checks @{ bash = $checks.bash; python = $checks.python; mitmdump = $checks.mitmdump } -LinkMode $Mode -Extra $extra
    if (-not $ok) { throw '运行时三项自检未全部通过，未写入 runtime-manifest.json 成功标记；请重跑安装器或检查网络依赖源' }
    Write-CompatRuntimeJson $TargetDir $Mode $checks

    Write-Step 'portable 嵌入式运行时安装完成：'
    Write-Host "  bash    : $($checks.paths.bash)"
    Write-Host "  python  : $($checks.paths.python)"
    Write-Host "  mitmdump: $($checks.paths.mitmdump)"
    Write-Host "  清单    : $(Join-Path $TargetDir 'runtime-manifest.json')"
  } finally {
    Remove-Item -LiteralPath $tmpWork -Recurse -Force -ErrorAction SilentlyContinue
  }
}

if ($FunctionsOnly) { return }
Invoke-PortableRuntimeInstall
