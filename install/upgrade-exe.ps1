<#
  upgrade-exe.ps1 - 密封态下升级用户态产物（v2.80a / D16）

  【为什么需要这个脚本】
  C:\Program Files\SbgBaselineGuard 落在受保护的 \Program Files 树里。密封模式下，
  非可信进程（包括管理员 PowerShell、资源管理器）覆盖 SbgService.exe / SbgCli.exe
  会被我们自己的驱动当场拒掉，报的还是「介质受写入保护」。这不是 bug，是设计要的
  语义；但它让"升级"没有正规路径：

    · 首装之所以没踩到，是因为那一刻 gSealedReady==0，驱动整层放行（时序侥幸）；
    · 一旦装好并在跑，手工 Copy-Item 换 exe 必然失败（VM 实测 2026-12-27）。

  所以升级用户态产物必须走固定顺序：
    切维护模式 -> 停服务/退出托盘与面板 -> 换文件 -> 起服务 -> 恢复原模式 -> 校验构建戳

  【用法】
    .\upgrade-exe.ps1 -Source 'C:\SbgData\stage4\x'
    .\upgrade-exe.ps1 -Source 'C:\SbgData\stage4\x' -KeepMode      # 不恢复原模式

  只换用户态文件（exe/dll/manifest/inf）；驱动 SbgFilter.sys 走 stage-driver.ps1
  （它靠 PendingFileRenameOperations 在 SMSS 阶段搬，热替换一定失败）。
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Source,
    [string]$InstallDir = 'C:\Program Files\SbgBaselineGuard',
    [switch]$KeepMode
)

$ErrorActionPreference = 'Stop'

$cli = Join-Path $InstallDir 'SbgCli.exe'
$cfg = Join-Path $InstallDir 'sbgconfig.ini'
$svcName = 'SbgBaselineGuard'

if (-not (Test-Path -LiteralPath $Source)) { throw "找不到源目录：$Source" }

# ---- 1. 记下当前模式（供最后恢复）----
$origMode = $null
if (Test-Path -LiteralPath $cfg) {
    $line = Select-String -Path $cfg -Pattern '^\s*mode\s*=' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($line) { $origMode = ($line.Line -split '=', 2)[1].Trim() }
}
Write-Host ("原模式（配置文件） = {0}" -f ($(if ($origMode) { $origMode } else { '未知' })))

# ---- 2. 切维护模式 ----
if (Test-Path -LiteralPath $cli) {
    & $cli mode maint | Out-Host
    Start-Sleep -Milliseconds 700
} else {
    Write-Warning '找不到 SbgCli.exe，跳过模式切换（若已装好，这一步会失败）'
}

# ---- 3. 停服务，退出托盘/面板 ----
# v2.82（G15）：sc.exe / taskkill.exe 的返回码必须看。原来一律接 Out-Null，
# 停服务失败（例如被安全软件/依赖卡住）时脚本会接着去覆盖正在使用的文件，
# 结果是"部分文件换了、部分没换"，而且一句提示都没有。
& sc.exe stop $svcName | Out-Null
$stopRc = $LASTEXITCODE
if ($stopRc -ne 0) { Write-Warning ("sc.exe stop {0} 返回 {1}（可能本来就没在运行）" -f $svcName, $stopRc) }
Start-Sleep -Seconds 3
foreach ($p in @('SbgTray.exe', 'SbgPanel.exe')) {
    & taskkill.exe /IM $p /F 2>&1 | Out-Null
    $tkRc = $LASTEXITCODE
    if ($tkRc -ne 0 -and $tkRc -ne 128) { Write-Warning ("taskkill {0} 返回 {1}" -f $p, $tkRc) }
}

# ---- 4. 换用户态文件（驱动不在此列）----
$files = @(
    'SbgService.exe', 'SbgCli.exe', 'SbgPanel.exe', 'SbgTray.exe',
    'SbgAct.exe', 'SbgMsg.dll', 'SbgPanel.exe.manifest', 'SbgFilter.inf'
)
$copied = 0
$failed = @()
foreach ($n in $files) {
    $src = Join-Path $Source $n
    if (-not (Test-Path -LiteralPath $src)) { continue }
    $dst = Join-Path $InstallDir $n
    try {
        Copy-Item -LiteralPath $src -Destination $dst -Force
        $copied++
        Write-Host ("  [OK]   {0}" -f $n)
    } catch {
        $failed += $n
        Write-Host ("  [FAIL] {0}  {1}" -f $n, $_.Exception.Message)
    }
}

# 校验：逐字节比对
$mismatch = @()
foreach ($n in $files) {
    $src = Join-Path $Source $n
    $dst = Join-Path $InstallDir $n
    if (-not (Test-Path -LiteralPath $src)) { continue }
    if (-not (Test-Path -LiteralPath $dst)) { continue }
    $h1 = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
    $h2 = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash
    if ($h1 -ne $h2) { $mismatch += $n }
}

# ---- 5. 起服务 ----
& sc.exe start $svcName | Out-Null
$startRc = $LASTEXITCODE
if ($startRc -ne 0) { Write-Warning ("sc.exe start {0} 返回 {1}" -f $svcName, $startRc) }
Start-Sleep -Seconds 3
$st = (Get-Service -Name $svcName -ErrorAction SilentlyContinue).Status

# ---- 6. 恢复原模式 ----
if (-not $KeepMode -and $origMode) {
    & $cli mode $origMode | Out-Host
    Start-Sleep -Milliseconds 700
}

# ---- 7. 汇报 ----
Write-Host ''
Write-Host ("换成功 {0} 个；拷贝异常 {1} 个；字节不一致 {2} 个；服务 {3}" -f $copied, $failed.Count, $mismatch.Count, $st)
if ($failed.Count) { Write-Host ("  拷贝异常：{0}" -f ($failed -join ', ')) }
if ($mismatch.Count) { Write-Host ("  字节不一致：{0}" -f ($mismatch -join ', ')) }
if (Test-Path -LiteralPath $cli) {
    Write-Host ''
    & $cli stats | Select-String '构建戳|模式' | ForEach-Object { Write-Host ('  ' + $_.Line.Trim()) }
}
if ($failed.Count -or $mismatch.Count) { exit 1 }
exit 0
