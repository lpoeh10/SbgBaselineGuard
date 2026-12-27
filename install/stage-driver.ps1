<#
  stage-driver.ps1 - 把新版 SbgFilter.sys 排进"下次开机替换"（v2.13）

  实测结论（两条，都是踩出来的）：
    1) 已加载的驱动映像**是**被系统锁住的：即使在临时解锁窗口里覆盖，也会报
       "The process cannot access the file ... being used by another process"。
       所以不能热替换，只能让 SMSS 在开机、驱动加载之前换。
    2) "驱动文件可以随便改"只对**没被加载**的副本成立——安装目录里那份能改，
       但它不是 ImagePath，改了不生效。真正加载的是 ImagePath 指的那份：
       默认 \SystemRoot\System32\drivers\SbgFilter.sys。

  所以脚本这么做：
    a. 从注册表读 ImagePath，算出真实目标（不猜安装目录）
    b. 新驱动放到不受保护的 C:\SbgData\stage\，避免撞上自己的只读拦截
    c. 备份现役到 <target>.bak（借 1 分钟解锁窗口，只在没有备份时做）
    d. 写 PendingFileRenameOperations 两步搬运：
         target -> target.old   （先把现役挪开）
         stage  -> target       （新驱动就位）
       SMSS 在任何驱动加载之前按顺序执行，不需要"覆盖已存在文件"的语义

  用法（管理员）：
    .\stage-driver.ps1 -NewSys 'C:\SbgPkg\v213\SbgFilter.sys'

  还原：把 <target>.bak 覆盖回去（同样借解锁窗口），再重启。
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$NewSys,
    [string]$InstallDir = 'C:\Program Files\SbgBaselineGuard'
)

$ErrorActionPreference = 'Stop'

$svc = 'HKLM:\SYSTEM\CurrentControlSet\Services\SbgFilter'
$sm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
$stageDir = 'C:\SbgData\stage'

if (-not (Test-Path -LiteralPath $NewSys)) { throw "找不到新驱动：$NewSys" }

# a. 真实目标 = ImagePath 展开
$img = (Get-ItemProperty -Path $svc -Name ImagePath).ImagePath
$target = $img
if ($target -like '\SystemRoot\*') { $target = Join-Path $env:SystemRoot ($target.Substring(12)) }
elseif ($target -like '\??\*') { $target = $target.Substring(4) }
elseif ($target -like 'System32\*') { $target = Join-Path $env:SystemRoot $target }
elseif ($target -notmatch '^[A-Za-z]:') { $target = Join-Path $env:SystemRoot $target }
$target = [IO.Path]::GetFullPath($target)

if (-not (Test-Path -LiteralPath $target)) { throw "ImagePath 指向的驱动不存在：$target" }
Write-Host ("ImagePath = {0}" -f $img)
Write-Host ("真实目标  = {0}" -f $target)

$newHash = (Get-FileHash -LiteralPath $NewSys -Algorithm SHA256).Hash
$curHash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
if ($newHash -eq $curHash) {
    Write-Host ("磁盘上已经是这份驱动（{0}），无需搬运。" -f $newHash)
    return
}

# b. 暂存到不受保护的目录
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
$staged = Join-Path $stageDir 'SbgFilter.new.sys'
Copy-Item -LiteralPath $NewSys -Destination $staged -Force
Write-Host ("已暂存：{0}  ({1} bytes)" -f $staged, (Get-Item -LiteralPath $staged).Length)

# c. 备份现役（借解锁窗口；只在没有备份时做）
$backup = $target + '.bak'
if (Test-Path -LiteralPath $backup) {
    Write-Host ("已有备份：{0}，保留不动" -f $backup)
} else {
    $cli = Join-Path $InstallDir 'SbgCli.exe'
    $unlocked = $false
    if (Test-Path -LiteralPath $cli) { & $cli protect off 1 | Out-Null; $unlocked = $true; Start-Sleep -Milliseconds 400 }
    try {
        Copy-Item -LiteralPath $target -Destination $backup -Force
        Write-Host ("已备份：{0}  ({1} bytes)" -f $backup, (Get-Item -LiteralPath $backup).Length)
    } finally {
        if ($unlocked) { & $cli protect on | Out-Null }
    }
}

# d. 写开机搬运队列
$cur = (Get-ItemProperty -Path $sm -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
if (-not $cur) { $cur = @() }
$cur = @($cur)

$kept = New-Object System.Collections.Generic.List[string]
for ($i = 0; $i -lt $cur.Count; $i += 2) {
    $s = $cur[$i]
    $d = if ($i + 1 -lt $cur.Count) { $cur[$i + 1] } else { '' }
    if ($s -like '*SbgFilter.new.sys*' -or $s -like '*SbgFilter.old.sys*' -or $s -like '*\drivers\SbgFilter*.sys') { continue }
    $kept.Add($s); $kept.Add($d)
}
# v2.51（E44）：上一轮搬剩下的 target.old 如果不先删掉，第一步 target -> target.old
# 会因为"目标已存在"在 SMSS 阶段失败（失败是静默的，只写进 BootExecute 日志），
# 结果就是排队了却永远换不上，下次开机还报同一个队列。所以先排一个删除项：
# PendingFileRenameOperations 里"目的名为空"就是删除。
if (Test-Path -LiteralPath ($target + '.old')) {
    $kept.Add('\??\' + $target + '.old'); $kept.Add('')
}
$kept.Add('\??\' + $target);  $kept.Add('\??\' + $target + '.old')
$kept.Add('\??\' + $staged);  $kept.Add('\??\' + $target)
Set-ItemProperty -Path $sm -Name PendingFileRenameOperations -Value ([string[]]$kept.ToArray()) -Type MultiString

# e. 自检
$chk = (Get-ItemProperty -Path $sm -Name PendingFileRenameOperations).PendingFileRenameOperations
if (@($chk | Where-Object { $_ -like '*SbgFilter.new.sys*' }).Count -eq 0) { throw '队列自检失败：没有 SbgFilter.new.sys' }
if (@($chk | Where-Object { $_ -like '*.old' }).Count -eq 0) { throw '队列自检失败：没有 .old 搬运项' }

Write-Host ''
Write-Host '已排入开机替换队列（SMSS 阶段、任何驱动加载之前执行）：'
$chk | ForEach-Object { Write-Host ('  ' + $_) }
Write-Host ''
Write-Host ("现役 sha256 = {0}" -f $curHash)
Write-Host ("待换 sha256 = {0}" -f $newHash)
Write-Host '不重启就继续由内存里的旧驱动防护；重启后自动换成新驱动。'
