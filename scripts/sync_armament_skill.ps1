[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$SourceDir,

    [Parameter(Mandatory = $true)]
    [Alias('TargetDir')]
    [string[]]$TargetDirs,

    [switch]$Apply
)

$ErrorActionPreference = 'Stop'

# 输出编码统一为无 BOM UTF-8：调用方若以 windowsHide / CREATE_NO_WINDOW 新建控制台，
# 会继承系统 OEM 代码页（如中文 Windows 的 CP936/GBK），不显式设置会让管道中文变 GBK 字节。
try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
    $OutputEncoding = [System.Text.Encoding]::UTF8
} catch {}

$sourceFull = [System.IO.Path]::GetFullPath($SourceDir)
if (-not (Test-Path -LiteralPath $sourceFull -PathType Container)) {
    Write-Error "SourceDir 不存在：$sourceFull"
    exit 2
}

$managedTopFiles = @('SKILL.md') | Where-Object {
    Test-Path -LiteralPath (Join-Path $sourceFull $_) -PathType Leaf
}
$managedDirs = @('references', 'agents', 'skills') | Where-Object {
    Test-Path -LiteralPath (Join-Path $sourceFull $_) -PathType Container
}

function Get-RelPath([string]$Base, [string]$Full) {
    $b = [System.IO.Path]::GetFullPath($Base).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    $f = [System.IO.Path]::GetFullPath($Full)
    return $f.Substring($b.Length).Replace('\', '/')
}

function Get-ManagedManifest([string]$Dir) {
    $map = @{}
    foreach ($name in $managedTopFiles) {
        $src = Join-Path $Dir $name
        $map[(Get-RelPath $Dir $src)] = $src
    }
    foreach ($sub in $managedDirs) {
        $subPath = Join-Path $Dir $sub
        Get-ChildItem -LiteralPath $subPath -Recurse -File -Force | ForEach-Object {
            $rel = Get-RelPath $Dir $_.FullName
            if ($rel -match '(^|/)__pycache__(/|$)' -or $rel.EndsWith('.pyc')) { return }
            $map[$rel] = $_.FullName
        }
    }
    return $map
}

function Invoke-MirrorForTarget([string]$TargetDir) {
    $dstFull = [System.IO.Path]::GetFullPath($TargetDir)
    $srcMap = Get-ManagedManifest $sourceFull
    $dstMap = @{}
    foreach ($sub in $managedDirs) {
        $dstSub = Join-Path $dstFull $sub
        if (Test-Path -LiteralPath $dstSub -PathType Container) {
            Get-ChildItem -LiteralPath $dstSub -Recurse -File -Force | ForEach-Object {
                $rel = Get-RelPath $dstFull $_.FullName
                $dstMap[$rel] = $_.FullName
            }
        }
    }
    foreach ($name in @('SKILL.md')) {
        $p = Join-Path $dstFull $name
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            $dstMap[$name] = $p
        }
    }

    $toAdd = @()
    $toModify = @()
    $unchanged = @()
    $toDelete = @()

    foreach ($rel in ($srcMap.Keys | Sort-Object)) {
        if (-not $dstMap.ContainsKey($rel)) {
            $toAdd += $rel
        } else {
            $hSrc = (Get-FileHash -LiteralPath $srcMap[$rel] -Algorithm SHA256).Hash
            $hDst = (Get-FileHash -LiteralPath $dstMap[$rel] -Algorithm SHA256).Hash
            if ($hSrc -ne $hDst) { $toModify += $rel } else { $unchanged += $rel }
        }
    }
    foreach ($rel in ($dstMap.Keys | Sort-Object)) {
        # 仅清理受管范围：受管目录内不在源清单的文件；SKILL.md 若源不存在不动（源无则不纳入受管）
        if ($rel -eq 'SKILL.md') {
            if (-not ($managedTopFiles -contains 'SKILL.md')) { continue }
        } elseif (-not $srcMap.ContainsKey($rel)) {
            $toDelete += $rel
            continue
        }
        if (-not $srcMap.ContainsKey($rel)) { $toDelete += $rel }
    }

    Write-Output ("[sync_armament_skill] 目标: {0}（diff 预览：新增 {1}，修改 {2}，删除 {3}，未变 {4}）" -f $dstFull, $toAdd.Count, $toModify.Count, $toDelete.Count, $unchanged.Count)
    foreach ($r in $toAdd) { Write-Output "  [新增] $r" }
    foreach ($r in $toModify) { Write-Output "  [修改] $r" }
    foreach ($r in $toDelete) { Write-Output "  [删除] $r" }
    Write-Output "  [受管清单] SKILL.md $(@($managedDirs -join ', '))（非受管目录如 framework/ 保持不动）"

    if (-not $Apply) {
        return
    }

    # 覆盖前先备份整个目标目录到同级 <TargetDir>.bak-<timestamp>
    $stamp = Get-Date -Format 'yyyyMMddHHmmssfff'
    $bakDir = "$dstFull.bak-$stamp"
    Copy-Item -LiteralPath $dstFull -Destination $bakDir -Recurse -Force
    Write-Output "  [备份] 已备份原目标到 $bakDir"

    if (-not (Test-Path -LiteralPath $dstFull -PathType Container)) {
        New-Item -ItemType Directory -Path $dstFull -Force | Out-Null
    }

    foreach ($rel in $toDelete) {
        $p = $dstMap[$rel]
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            Remove-Item -LiteralPath $p -Force
        }
    }

    foreach ($rel in ($srcMap.Keys | Sort-Object)) {
        $dstFile = Join-Path $dstFull ($rel.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        $dstParent = Split-Path -Parent $dstFile
        if (-not (Test-Path -LiteralPath $dstParent -PathType Container)) {
            New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
        }
        Copy-Item -LiteralPath $srcMap[$rel] -Destination $dstFile -Force
    }

    # 清理受管目录内残留的空子目录（不动受管目录本身与 framework 等非受管目录）
    foreach ($sub in $managedDirs) {
        $dstSub = Join-Path $dstFull $sub
        if (Test-Path -LiteralPath $dstSub -PathType Container) {
            $emptyDirs = Get-ChildItem -LiteralPath $dstSub -Recurse -Directory -Force |
                Sort-Object { $_.FullName.Length } -Descending
            foreach ($ed in $emptyDirs) {
                if (@(Get-ChildItem -LiteralPath $ed.FullName -Force).Count -eq 0) {
                    Remove-Item -LiteralPath $ed.FullName -Force
                }
            }
        }
    }

    # 哈希复验
    $verifyFail = @()
    foreach ($rel in $srcMap.Keys) {
        $dstFile = Join-Path $dstFull ($rel.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        if (-not (Test-Path -LiteralPath $dstFile -PathType Leaf)) {
            $verifyFail += $rel
            continue
        }
        $hSrc = (Get-FileHash -LiteralPath $srcMap[$rel] -Algorithm SHA256).Hash
        $hDst = (Get-FileHash -LiteralPath $dstFile -Algorithm SHA256).Hash
        if ($hSrc -ne $hDst) { $verifyFail += $rel }
    }
    if ($verifyFail.Count -gt 0) {
        Write-Error "同步后哈希校验失败：$($verifyFail -join ', ')"
        exit 3
    }
    Write-Output "  [同步完成] 受管文件 $($srcMap.Count) 个哈希校验全部通过"
}

foreach ($td in $TargetDirs) {
    Invoke-MirrorForTarget $td
}
