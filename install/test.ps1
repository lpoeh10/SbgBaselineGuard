#===========================================================================
#  test.ps1  -  系统基线保护器 · 验收测试（在 VM 里跑）
#---------------------------------------------------------------------------
#  不需要点面板，全程命令行验证四条路径：
#    A. 批准 -> 写入成功
#    B. 拒绝 -> 立刻失败（ACCESS_DENIED）
#    C. 不理会 -> 超时失败（耗时≈超时秒数），驱动不会挂死
#    D. 维护模式 -> 直接放行
#
#  用法： powershell -ExecutionPolicy Bypass -File install\test.ps1
#===========================================================================
param([string]$Dir = (Join-Path $env:ProgramFiles 'SbgBaselineGuard'))
$ErrorActionPreference = 'Stop'
$cli = Join-Path $Dir 'SbgCli.exe'
if (-not (Test-Path $cli)) { throw "找不到 $cli，先运行 install.ps1" }

function Step($t) { Write-Host "`n== $t ==" -ForegroundColor Cyan }
# v2.51（E76）：原来 Get-Id 和 Get-Pid2 各自跑一次 `list`，两次之间队列可能已经
# 变化（超时、下一个请求进来），于是 allow 拿到的 id 和 pid 不是同一条 —— 有时
# 会去批准一个根本不存在/已经超时的 id，测试看着"下发成功"其实什么也没批。
# 这里一次取值，id/pid 天然配对。
function Get-Pending {
    $out = & $cli list
    $line = $out | Where-Object { $_ -match '^\d+\s+\d+\s+(create-write|write)' } | Select-Object -First 1
    if (-not $line) { return $null }
    $f = ($line -split '\s+')
    return [pscustomobject]@{ Id = [int]$f[0]; Pid = [int]$f[1] }
}

Step '0. 驱动是否在线'
& $cli ping
& $cli stats
& $cli mode normal | Out-Null
& $cli timeout 15 | Out-Null

Step 'A. 批准路径'
$job = Start-Job -ScriptBlock { param($c) & $c testwrite } -ArgumentList $cli
Start-Sleep -Milliseconds 1200
$pend = Get-Pending
if (-not $pend) { Write-Host '  没抓到待批请求！' -ForegroundColor Red }
else {
    $id = $pend.Id
    $p = $pend.Pid
    Write-Host "  抓到请求 id=$id pid=$p"
    & $cli list
    & $cli allow $id $p 0
    $done = Wait-Job $job -Timeout 10
    Receive-Job $job
}
Remove-Job $job -Force -ErrorAction SilentlyContinue

Step 'B. 拒绝路径'
$job = Start-Job -ScriptBlock { param($c) & $c testwrite } -ArgumentList $cli
Start-Sleep -Milliseconds 1200
$pend = Get-Pending
if ($pend) { Write-Host "  抓到请求 id=$($pend.Id)，下发拒绝"; & $cli deny $pend.Id }
Wait-Job $job -Timeout 10 | Out-Null
Receive-Job $job
Remove-Job $job -Force -ErrorAction SilentlyContinue

Step 'C. 超时路径（不理会，等 15 秒）'
& $cli timeout 8 | Out-Null
$job = Start-Job -ScriptBlock { param($c) & $c testwrite } -ArgumentList $cli
Start-Sleep -Milliseconds 800
& $cli list
Write-Host '  故意不决策，等它自己超时…'
Wait-Job $job -Timeout 20 | Out-Null
Receive-Job $job
Remove-Job $job -Force -ErrorAction SilentlyContinue
& $cli timeout 30 | Out-Null

Step 'D. 维护模式放行'
& $cli mode maint | Out-Null
& $cli testwrite
& $cli mode normal | Out-Null

Step 'E. 收尾统计'
& $cli stats
& $cli list

Write-Host ''
Write-Host '判定标准：' -ForegroundColor Yellow
Write-Host '  A 的输出应为「写入成功」；B 应立即「错误 5」；C 应在约 8 秒后「错误 5」；D 应立即成功。'
Write-Host '  全程系统不应蓝屏、不应卡死；stats 里 拦截/批准/拒绝/超时 都应大于 0。'

