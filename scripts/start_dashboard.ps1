param(
    [int]$Port = 0,
    [string]$Target = "",
    [string]$Project = "",
    [string]$TrashDir = "",
    [switch]$Background,
    [switch]$NoOpen
)

$ErrorActionPreference = "Stop"
$Framework = Join-Path $PSScriptRoot "..\framework"
if (-not (Test-Path -LiteralPath (Join-Path $Framework "apf.py"))) {
    $Framework = Join-Path $PSScriptRoot ".."  # 兼容 GitHub 仓库源码布局
}
$Framework = (Resolve-Path -LiteralPath $Framework).Path
$ApfEntry = Join-Path $Framework "apf.py"

$pythonCandidates = @()
if ($env:APF_PYTHON) { $pythonCandidates += $env:APF_PYTHON }
foreach ($name in @("python.exe", "python", "python3", "py.exe")) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { $pythonCandidates += $cmd.Source }
}
$python = $null
foreach ($candidate in $pythonCandidates) {
    if ($candidate -and (Test-Path -LiteralPath $candidate)) {
        $python = $candidate
        break
    }
}
if (-not $python) {
    Write-Host "Python not found. Set APF_PYTHON to a Python 3 executable."
    if (-not $NoOpen) { Read-Host "Press Enter to close" }
    exit 1
}

$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

$arguments = @($ApfEntry, "dashboard")
if ($Port -gt 0) { $arguments += @("--port", "$Port") }
if ($Target) { $arguments += @("--target", $Target) }
if ($Project) { $arguments += @("--project", $Project) }
if ($TrashDir) { $arguments += @("--trash-dir", $TrashDir) }
if ($Background) { $arguments += "--background" }
if ($NoOpen) { $arguments += "--no-open" }

$previousPreference = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& $python @arguments
$code = $LASTEXITCODE
$ErrorActionPreference = $previousPreference
if ($code -ne 0 -and -not $NoOpen -and -not $Background) {
    Write-Host "Dashboard exited with code $code"
    Read-Host "Press Enter to close"
}
exit $code