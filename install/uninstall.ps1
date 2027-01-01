# 系统基线保护器 —— 卸载脚本
# 关键点：这东西会自己把 System32 锁成只读，所以卸载必须“先停驱动、再删文件”。
# 顺序：关缓存重定向（拆联接、搬回内容、还原 TEMP）→ 停后台服务 → 禁自启（防重启复活）
#       → 停过滤驱动（此时系统目录解锁）→ 删服务 → 删文件 → 删证书 → 归档区（默认保留）。
param(
    [switch]$KeepConfig,          # 保留 whitelist/trusted/baseline 等配置备份
    [switch]$TurnOffTestSigning,  # 同时关闭 testsigning（需重启才生效，谨慎）
    [switch]$PurgeData,           # 一并删除归档区 C:\SbgData（默认保留）
    # v2.80a（D13，VM 实测 2026-12-27）：由 Inno 卸载器调用时必须跳过"删安装目录"。
    # 实测事故：本脚本就在 {app}\_payload\install\ 里跑，powershell 正读着这个文件，
    # Remove-Item -Recurse 删到自己 → 重试 6 次仍失败 → Fail() → exit 1，
    # 后面删证书、归档、验收全被跳过（TEMP 没还原、证书和计划任务都留在系统里）。
    # 该目录本来就由 Inno 在文件删除阶段收走，不需要脚本重复删。
    [switch]$SkipAppDir
)

$ErrorActionPreference = 'Stop'

# 有些环境（沙箱 / 精简 PATH）里没有 System32，脚本内部统一靠绝对路径调用系统工具
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\Wbem;" + $env:PATH
function Say($m) { Write-Host $m }
function Fail($m) { Write-Host "[失败] $m" -ForegroundColor Red; exit 1 }

# ---------- 0. 管理员检查 ----------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Fail '需要以管理员身份运行本脚本。' }

# ---------- 1. 路径校验（缺失任一校验就不动删除逻辑） ----------
$sysRoot = [Environment]::GetEnvironmentVariable('SystemRoot')
if ([string]::IsNullOrWhiteSpace($sysRoot)) { Fail '取不到 SystemRoot，终止。' }
$S32 = [IO.Path]::GetFullPath((Join-Path $sysRoot 'System32'))
if ($S32 -notmatch '^[A-Za-z]:\\Windows\\System32$') { Fail "System32 路径异常：$S32" }
if (-not (Test-Path -LiteralPath $S32 -PathType Container)) { Fail "System32 不存在：$S32" }

$drvDir = [IO.Path]::GetFullPath((Join-Path $S32 'drivers'))
if ($drvDir -notmatch '^[A-Za-z]:\\Windows\\System32\\drivers$') { Fail "drivers 路径异常：$drvDir" }
$drvFile = Join-Path $drvDir 'SbgFilter.sys'

# 探测"目录联接"的真实状态：不看任何内部表，直接问文件系统。
# v2.80a（D9，VM 实测 2026-12-27）：卸载验收需要它。
#   实测事故：redirect.ps1 因为编码坏掉（UTF-8 无 BOM，PS 5.1 按 GBK 读 → 语法崩溃），
#   `-Undo` 一条都没执行，5 条目录联接（SystemTemp / Minidump / LiveKernelReports /
#   Panther / systemprofile 的 Temp）全留在系统里；而本脚本对外部命令失败不敏感，
#   最后照样打印"卸载完成，干净"。用户看到的是"干净"，实际系统里还有 5 个指向
#   C:\SbgData 的活联接——一旦归档区被删就成了死路径。
#   现在还原后与验收各探测一次，有残留就明确报 FAIL 并列出路径。
function Get-SbgResidualLinks {
    $cand = @(
        'C:\Windows\Temp', 'C:\Windows\SystemTemp', 'C:\Windows\Prefetch', 'C:\Windows\Minidump',
        'C:\Windows\LiveKernelReports', 'C:\Windows\Panther', 'C:\Windows\Logs',
        'C:\Windows\SoftwareDistribution\Download', 'C:\Windows\System32\LogFiles',
        'C:\Windows\System32\config\systemprofile\AppData\Local\Temp',
        'C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization',
        'C:\Windows\ServiceProfiles\LocalService\AppData\Local\FontCache',
        'C:\Windows\ServiceProfiles\LocalService\AppData\Local\Microsoft\Windows\INetCache',
        'C:\ProgramData\Microsoft\Windows\WER'
    )
    foreach ($u in @(Get-ChildItem -LiteralPath 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue)) {
        if (@('Public', 'Default', 'Default User', 'All Users') -contains $u.Name) { continue }
        foreach ($r in @('AppData\Local\Temp', 'AppData\Local\Microsoft\Windows\INetCache',
                         'AppData\Local\Microsoft\Windows\Explorer')) {
            $cand += (Join-Path $u.FullName $r)
        }
    }
    $out = New-Object System.Collections.ArrayList
    foreach ($p in $cand) {
        $i = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        if ($i -and ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { [void]$out.Add($p) }
    }
    return $out.ToArray()
}

$instDir = [IO.Path]::GetFullPath((Join-Path $env:ProgramFiles 'SbgBaselineGuard'))
if ($instDir -notmatch '^[A-Za-z]:\\Program Files\\SbgBaselineGuard$') { Fail "安装目录路径异常：$instDir" }

Say "驱动文件：$drvFile"
Say "安装目录：$instDir"
Say ''

# ---------- 1.5 先退出密封只读（v2.53 / E98；v2.80a 提前到所有还原动作之前） ----------
# 密封模式下 sc.exe / powershell.exe 虽然属于"受信维护宿主"，但
# \REGISTRY\MACHINE\SYSTEM\...\Services 与 \Windows 下的建目录/建联接都属于受保护写入，
# 会被驱动当场拒绝（ERROR_WRITE_PROTECT）。
# v2.74j（B5）曾经把这一步提到 `redirect.ps1 -Undo` 之前，但**只提到 undo 之前**，
# 仍然排在 `cache off` 后面。v2.80a（D11，VM 实测 2026-12-27 卸载实跑）确认这是错的：
# cache off 要做的正是"拆 \Windows 下的目录联接 + 把内容搬回来 + 还原 TEMP"，
# 在密封态下会被自己驱动拦，实测当场报"[警告] 仍有目录联接未拆除"。
# 现在把出密封提到最前面，后面所有还原动作都在审计模式下做。
$cli = Join-Path $instDir 'SbgCli.exe'
$svcNow = Get-Service -Name 'SbgBaselineGuard' -ErrorAction SilentlyContinue
if ((Test-Path -LiteralPath $cli -PathType Leaf) -and $svcNow -and $svcNow.Status -eq 'Running') {
    Say '[0/6] 退出密封只读（切审计模式）'
    & $cli mode audit 2>&1 | Out-Null
    Start-Sleep -Milliseconds 800
    $mNow = (& $cli mode 2>&1 | Out-String)
    if ($mNow -match 'audit|审计') { Say '    已切到审计模式' }
    else { Say '    [警告] 未能切到审计模式，下面的还原与 sc 操作可能被自身驱动拦下' }
}

# ---------- 2. 先关重定向（必须在停服务之前） ----------
# 重定向靠的是“目录联接”。如果先删程序再拆联接，那 9 个联接就会指向一个
# 已经不存在的 C:\SbgData，资源管理器里的临时目录会变成死路径。
# SbgCli cache off 会拆联接、把内容合并搬回原位置、还原 TEMP/TMP 与浏览器策略。
if (Test-Path -LiteralPath $cli -PathType Leaf) {
    # v2.80a（D12，VM 实测 2026-12-27）：原来要求服务必须 Running 才走这一步。
    # 实测事故：用户先跑过一次被中断的卸载，服务已经 STOPPED，于是整段被跳过，
    # TEMP/TMP 永久停在 C:\SbgData\... 上（后续会话的临时目录全是死路径）。
    # SbgCli 是通过通信端口直接找驱动的，不依赖后台服务进程，所以只判它存在。
    Say '[0/6] 关闭缓存重定向并还原临时目录'
    & $cli cache off | Out-Null
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 500
        $st = & $cli cache 2>$null | Out-String
        if ($st -match '临时文件/缓存重定向：关闭') { break }
    }
    $left = (& $cli cache 2>$null | Out-String)
    if ($left -match '\[已接管\]') {
        # v2.80a（D11）：这里出现"已接管"有两种可能，不能一律当失败：
        #   1) 服务管的联接没拆干净 —— 真问题，后面验收会判 FAIL；
        #   2) install\redirect.ps1 管的那 5 条还在 —— 它们本来就不归 cache off 管，
        #      紧接着的 `redirect.ps1 -Undo` 才负责还原（实测每次到这里必然是这种）。
        # 所以这里只提示，判定留给 undo 之后和 [6/6] 验收。
        Say '    [提示] 还有联接标记：服务管的应已拆除；安装脚本管的 5 条由下一步还原'
    } else { Say '    联接已拆除，临时目录已还原' }
} else {
    Say '[0/6] 找不到 SbgCli.exe，跳过重定向还原（将由下面的环境变量兜底核对）'
}

# v2.27 起，一批"必须可写"的目录（Minidump / LiveKernelReports / systemprofile\Temp …）
# 由 redirect.ps1 搬到了 C:\SbgData。这一步单独还原，跟 cache off 那一套互不重叠。
$redir = Join-Path $PSScriptRoot 'redirect.ps1'
if (Test-Path -LiteralPath $redir) {
    Say '   还原 v2.27 新增的目录重定向'
    # v2.51（U02）：同 install.ps1 —— 用绝对路径调 Windows PowerShell，
    # 避免在 pwsh 7 / 精简 PATH 下 'powershell' 解析不到。
    $ps1 = Join-Path $S32 'WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $ps1)) { $ps1 = 'powershell.exe' }
    & $ps1 -NoProfile -ExecutionPolicy Bypass -File $redir -Undo
    # v2.80a（D9）：redirect.ps1 是外部进程，它失败不会打断本脚本 —— 必须自己探测一次。
    $residual1 = @(Get-SbgResidualLinks)
    if ($residual1.Count -gt 0) {
        Say ('    [警告] 还原后仍有 {0} 条目录联接未拆除：' -f $residual1.Count)
        $residual1 | ForEach-Object { Say ('        ' + $_) }
        Say '    （卸载会继续；下面的验收也会再核对一次，有残留会判失败）'
    } else { Say '    目录联接已全部还原' }
}

# v2.80a（D12，VM 实测 2026-12-27）：环境变量兜底核验。
# 无论上面 cache off / redirect.ps1 -Undo 是否跑成，这里都直接问系统一遍：
# TEMP/TMP 只要还指着归档区 C:\SbgData，就按系统默认值改回去。
# 实测事故就是这一步缺失导致卸载后 TEMP 永久停在
# C:\SbgData\Users\S-1-5-~1\Temp（归档区一删，所有进程的临时目录全成死路径）。
foreach ($scope in @('Machine', 'User')) {
    if ($scope -eq 'Machine') { $want = '%SystemRoot%\TEMP' }
    else { $want = '%USERPROFILE%\AppData\Local\Temp' }
    foreach ($vn in @('TEMP', 'TMP')) {
        $cur = [Environment]::GetEnvironmentVariable($vn, $scope)
        if ($cur -and $cur -match 'SbgData') {
            try {
                [Environment]::SetEnvironmentVariable($vn, $want, $scope)
                Say "    [修复] $scope 级 $vn : $cur  →  $want"
            } catch { Say "    [警告] $scope 级 $vn 还原失败：$($_.Exception.Message)" }
        }
    }
}

# ---------- 3. 停后台服务并禁自启 ----------
Say '[1/6] 停止后台服务 SbgBaselineGuard 并禁用自启'
$svc = Get-Service -Name 'SbgBaselineGuard' -ErrorAction SilentlyContinue
if ($svc) {
    & sc.exe config SbgBaselineGuard start= disabled | Out-Null
    if ($LASTEXITCODE -ne 0) { Say '    [警告] 禁用自启失败（返回码非 0），继续' }
    & sc.exe stop SbgBaselineGuard | Out-Null
    if ($LASTEXITCODE -ne 0) { Say '    [警告] 停止请求返回码非 0，继续等待状态' }
    $stoppedNow = $false
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 300
        if ((Get-Service 'SbgBaselineGuard' -ErrorAction SilentlyContinue).Status -eq 'Stopped') { $stoppedNow = $true; break }
    }
    # v2.53：原来无条件打印"服务已停止"。现在只有真停住才说停住，
    # 否则明确告诉用户后面会强杀进程（Stop-Process 可能触发 SCM 的 5000 重启）。
    if ($stoppedNow) { Say '    服务已停止' } else { Say '    [警告] 服务未进入 STOPPED，后面强杀进程兜底' }
} else { Say '    服务不存在，跳过' }

# 残留进程（服务被强杀时可能留下；托盘一定要结束，它的当前目录就在安装目录里，会挡住删除）
foreach ($n in @('SbgService', 'SbgPanel', 'SbgTray')) {
    $p = Get-Process -Name $n -ErrorAction SilentlyContinue
    if ($p) { $p | Stop-Process -Force -ErrorAction SilentlyContinue; Say "    已结束残留进程 $n" }
}
Start-Sleep -Milliseconds 500

# 计划任务与事件源（v2.10 新增：托盘登录自启、开机兜底拉服务、事件日志源）
foreach ($t in @('SbgTray', 'SbgBootGuard', 'SbgBootEvidence', 'SbgTreeVerify', 'SbgTreeQuick', 'SbgTreeFull', 'SbgBreaker')) {
    if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
        & "$S32\schtasks.exe" /delete /tn $t /f 2>&1 | Out-Null
        Say "    已删除计划任务 $t"
    }
}
# Defender 进程排除也要还原：安装时为了让整树哈希不被逐个文件扫描，把 SbgCli/SbgService
# 加进了"进程排除"。卸载不清理会在系统里留一条指向已删路径的排除项。
# 注意：只摘掉指向本安装目录的那几条，绝不整表清空（用户其它排除项必须原样保留）。
$mp = Get-MpPreference -ErrorAction SilentlyContinue
if ($mp -and $mp.ExclusionProcess) {
    $keep = @($mp.ExclusionProcess | Where-Object { $_ -and ($_ -notlike "$instDir\*") })
    if ($keep.Count -ne @($mp.ExclusionProcess).Count) {
        try {
            Set-MpPreference -ExclusionProcess $keep -ErrorAction Stop
            Say '    已移除 Defender 里的程序排除项'
        } catch { Say '    移除 Defender 排除项失败（可忽略）' }
    }
}
$evtKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\SbgBaselineGuard'
if (Test-Path -LiteralPath $evtKey) {
    Remove-Item -LiteralPath $evtKey -Recurse -Force -ErrorAction SilentlyContinue
    Say '    已注销事件日志源 SbgBaselineGuard'
}

# ---------- 3. 停过滤驱动（这一步之后 System32 才解锁） ----------
Say '[2/6] 停止过滤驱动 SbgFilter（停下后系统目录解除只读）'
$flt = Get-Service -Name 'SbgFilter' -ErrorAction SilentlyContinue
if ($flt) {
    & sc.exe config SbgFilter start= demand | Out-Null
    # v2.51（E87）：minifilter 用 sc stop 经常直接失败（1052 服务不可控 / 1011），
    # 而 fltmc unload 才是正规下线方式（跟 install.ps1 -Uninstall 的 E77 同一处坑）。
    # 先 fltmc，失败再退回 sc stop，两个都不行才判失败。
    $info = & "$S32\fltmc.exe" unload SbgFilter 2>&1 | Out-String
    if ($info -match '失败|错误|failed|0x') { Say ("    fltmc unload 未成功：{0}" -f $info.Trim()) }
    $gone = $false
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 300
        $listed = & "$S32\fltmc.exe" filters 2>$null | Select-String -SimpleMatch 'SbgFilter'
        if (-not $listed) { $gone = $true; break }
    }
    if (-not $gone) {
        # 退回 SCM：sc stop 可能阻塞，用子进程 + 轮询，避免卡死脚本
        $p = Start-Process -FilePath "$S32\sc.exe" -ArgumentList 'stop', 'SbgFilter' -PassThru -WindowStyle Hidden
        $null = $p.WaitForExit(15000)
        for ($i = 0; $i -lt 30; $i++) {
            Start-Sleep -Milliseconds 500
            $listed = & "$S32\fltmc.exe" filters 2>$null | Select-String -SimpleMatch 'SbgFilter'
            if (-not $listed) { $gone = $true; break }
        }
    }
    if ($gone) { Say '    驱动已卸载出过滤链' }
    else {
        Say '    [警告] 驱动仍在过滤链里。可能还有程序正卡在被拦截的写入上。'
        Say '    请重启一次，然后在“安全模式”下再次运行本脚本（安全模式不会加载它）。'
        Fail '驱动未能卸载，中止删除步骤，避免半卸载状态。'
    }
} else { Say '    驱动服务不存在，跳过' }

# ---------- 3.5 清掉"下次开机搬运"队列与驱动备份（v2.13 新增） ----------
# v2.13 换驱动靠 PendingFileRenameOperations。卸载如果不撤这两条，
# 下次开机会去搬一个已经不存在的文件，留下 .old 垃圾；所以必须显式删掉。
Say '[2.5/6] 清理驱动搬运队列与备份'
$smKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
$pfro = (Get-ItemProperty -Path $smKey -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
if ($pfro) {
    $kept = New-Object System.Collections.Generic.List[string]
    $drop = 0
    $arr = @($pfro)
    if ($arr.Count % 2 -ne 0) {
        # 条目数为奇数说明读到的东西不是成对的 src/dst（别家软件写坏或读取时丢了空串），
        # 这时候按对重排会把整张表搬错，宁可不碰。
        Say "    ! 队列条目数为奇数（$($arr.Count)），为避免搬错，本次不修改该队列"
    } else {
    for ($i = 0; $i -lt $arr.Count; $i += 2) {
        $s = $arr[$i]
        $d = if ($i + 1 -lt $arr.Count) { $arr[$i + 1] } else { '' }
        # v2.51（E53）：只按"源路径"匹配。原来还匹配了 $d，
        # 但删除型条目的目的名本来就是空串；一旦数组因为某种原因少了一项，
        # 下标配对就会整体错位，那时按 $d 匹配可能把别人的条目删掉。
        # 源路径匹配已经足够：我们自己排的每一条，源里都带 SbgFilter。
        if ($s -match 'SbgFilter') { $drop++; continue }
        $kept.Add($s); $kept.Add($d)
    }
    if ($drop -gt 0) {
        if ($kept.Count -gt 0) {
            Set-ItemProperty -Path $smKey -Name PendingFileRenameOperations -Value ([string[]]$kept.ToArray()) -Type MultiString
        } else {
            Remove-ItemProperty -Path $smKey -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
        }
        Say "    已撤掉 $drop 组与 SbgFilter 相关的搬运项"
    } else { Say '    队列里没有与 SbgFilter 相关的项' }
    }
} else { Say '    队列为空，跳过' }

$drvFull = [IO.Path]::GetFullPath($drvFile)
foreach ($sfx in @('.bak', '.old')) {
    $p2 = $drvFull + $sfx
    if (Test-Path -LiteralPath $p2) {
        Remove-Item -LiteralPath $p2 -Force -ErrorAction SilentlyContinue
        Say "    已删除 $p2"
    }
}
if (Test-Path -LiteralPath 'C:\SbgData\stage') {
    Remove-Item -LiteralPath 'C:\SbgData\stage' -Recurse -Force -ErrorAction SilentlyContinue
    Say '    已删除 C:\SbgData\stage（v2.13 驱动暂存区）'
}

# ---------- 3.6 摘掉磁盘层写保护 SbgDiskFilter（v2.0 随装，必须有对应卸载） ----------
# 顺序不能反：先从两个设备安装类的 UpperFilters 里摘掉，再删服务与驱动文件。
# 只删服务不动 UpperFilters 的话，下次开机磁盘类驱动仍按名字去 Attach，找不到驱动会报设备错误。
Say '[2.6/6] 卸载磁盘层写保护 SbgDiskFilter'
$removedCls = 0
foreach ($clsId in '{4D36E967-E325-11CE-BFC1-08002BE10318}', '{71A27CDD-812A-11D0-BEC7-08002BE2092F}') {
    $cp = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$clsId"
    if (-not (Test-Path $cp)) { continue }
    $v = (Get-ItemProperty -Path $cp -Name UpperFilters -ErrorAction SilentlyContinue).UpperFilters
    if (-not $v) { continue }
    $cur = @($v)
    $new = @($cur | Where-Object { $_ -ne 'SbgDiskFilter' })
    if ($new.Count -ne $cur.Count) {
        if ($new.Count -eq 0) {
            Remove-ItemProperty -Path $cp -Name UpperFilters -ErrorAction SilentlyContinue
        } else {
            Set-ItemProperty -Path $cp -Name UpperFilters -Value $new -Type MultiString
        }
        $removedCls++
        $nm = if ($clsId -match '4D36E967') { 'DiskDrive' } else { 'Volume' }
        Say "    已从 $nm 的 UpperFilters 移除 SbgDiskFilter"
    }
}
if ($removedCls -eq 0) { Say '    设备安装类里没有 SbgDiskFilter，跳过' }
& "$S32\sc.exe" stop SbgDiskFilter 2>$null | Out-Null
& "$S32\sc.exe" delete SbgDiskFilter 2>$null | Out-Null
Remove-Item -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\SbgDiskFilter' -Recurse -Force -ErrorAction SilentlyContinue
$dDisk = Join-Path $drvDir 'SbgDiskFilter.sys'
if (Test-Path -LiteralPath $dDisk) {
    Remove-Item -LiteralPath $dDisk -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $dDisk) {
        Say '    [i] 磁盘层驱动仍被内核占用，重启后会自动释放（已摘出设备栈，不会再加回来）'
    } else { Say '    已删除 SbgDiskFilter.sys' }
}

# ---------- 4. 删服务登记 ----------
Say '[3/6] 删除服务登记'
foreach ($n in @('SbgFilter', 'SbgBaselineGuard')) {
    if (Get-Service -Name $n -ErrorAction SilentlyContinue) {
        & sc.exe delete $n | Out-Null
        Say "    已删除服务 $n"
    }
}

# ---------- 5. 删文件 ----------
Say '[4/6] 删除驱动与程序文件'
if (Test-Path -LiteralPath $drvFile -PathType Leaf) {
    $full = [IO.Path]::GetFullPath($drvFile)
    if ([IO.Path]::GetDirectoryName($full) -ne $drvDir) { Fail "驱动文件路径越界：$full" }
    Remove-Item -LiteralPath $full -Force
    Say "    已删除 $full"
} else { Say '    驱动文件不存在，跳过' }

if ($SkipAppDir) {
    # Inno 卸载器随后会删掉整个 {app}；脚本此刻就在里面跑，删自己必然失败。
    Say '    安装目录交由卸载器收走（-SkipAppDir），本脚本只清驱动与登记'
} elseif (Test-Path -LiteralPath $instDir -PathType Container) {
    if ($KeepConfig) {
        $bak = Join-Path $env:ProgramData 'SbgBaselineGuard_backup'
        if (-not (Test-Path -LiteralPath $bak)) { New-Item -ItemType Directory -Path $bak | Out-Null }
        foreach ($f in @('whitelist.txt', 'publishers.txt', 'trusted.txt', 'hostlist.txt', 'sbgconfig.ini', 'baseline.dat')) {
            $src = Join-Path $instDir $f
            if (Test-Path -LiteralPath $src -PathType Leaf) { Copy-Item -LiteralPath $src -Destination $bak -Force }
        }
        Say "    配置已备份到 $bak"
    }
    $full = [IO.Path]::GetFullPath($instDir)
    if ([IO.Path]::GetDirectoryName($full) -ne [IO.Path]::GetFullPath($env:ProgramFiles)) { Fail "安装目录路径越界：$full" }
    # 刚结束的进程可能还握着目录句柄（进程退出是异步的），重试几次再判定失败
    for ($i = 0; $i -lt 6; $i++) {
        try { Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction Stop; break }
        catch {
            if ($i -eq 5) { Fail ("安装目录删不掉：" + $_.Exception.Message + "（多半是托盘/面板还在跑，重登录后再运行一次本脚本）") }
            Start-Sleep -Milliseconds 700
        }
    }
    Say "    已删除 $full"
} else { Say '    安装目录不存在，跳过' }

# ---------- 6. 删自签证书 ----------
Say '[5/6] 清理自签证书'
# Cert: 驱动器在 -NoProfile 的独立 powershell.exe 会话里可能并不存在
# （与 install.ps1 同一个坑：会抛 "Cannot find drive"，这里被
#  -ErrorAction SilentlyContinue 吞掉，但证书就会漏删）。先兜底建出来。
# v2.80a（D14，VM 实测 2026-12-27）：主路径换成 certutil。
# 实测事故：-NoProfile 的 powershell.exe 会话里根本没有 Cert: 驱动器，
# 而 New-PSDrive 兜底也会静默失败（被 -ErrorAction SilentlyContinue 吞掉），
# 结果整段"删证书"什么也没干、还打印"没有找到对应证书"，卸载后
# Root 与 TrustedPublisher 里各留一张（certutil -store 复核得到 4 处命中）。
# certutil 走 crypt32 原生接口，不依赖 PSDrive，实测两个库都能清到 0。
$thumb = '03E09BFB20BBC30681FE3A8D86C6A41523783E2A'
$removed = 0
foreach ($store in @('Root', 'TrustedPublisher')) {
    $before = (& "$S32\certutil.exe" -store $store 2>&1 | Out-String)
    if ($before -notmatch 'Doubao Security') { continue }
    & "$S32\certutil.exe" -delstore $store $thumb 2>&1 | Out-Null
    & "$S32\certutil.exe" -delstore $store 'Doubao Security Tools' 2>&1 | Out-Null
    $after = (& "$S32\certutil.exe" -store $store 2>&1 | Out-String)
    if ($after -match 'Doubao Security') {
        Say "    [警告] $store 里仍有证书，改用 PS 兜底"
        if (-not (Test-Path -LiteralPath 'Cert:\')) {
            New-PSDrive -Name Cert -PSProvider Certificate -Root \ -Scope Global -ErrorAction SilentlyContinue | Out-Null
        }
        Get-ChildItem -Path "Cert:\LocalMachine\$store" -ErrorAction SilentlyContinue |
            Where-Object { $_.Subject -like '*Doubao Security*' } |
            ForEach-Object { Remove-Item -LiteralPath $_.PSPath -Force -ErrorAction SilentlyContinue }
    } else { $removed++ }
}
if ($removed -gt 0) { Say "    已清理 $removed 个证书库中的自签证书" } else { Say '    没有找到对应证书' }

if ($TurnOffTestSigning) {
    & "$S32\bcdedit.exe" /set testsigning off | Out-Null
    Say '    已关闭 testsigning（需重启生效）'
}

# ---------- 6.5 归档区 ----------
$dataRoot = 'C:\SbgData'
if (Test-Path -LiteralPath $dataRoot -PathType Container) {
    $sz = (Get-ChildItem -LiteralPath $dataRoot -Recurse -Force -File -ErrorAction SilentlyContinue |
           Measure-Object Length -Sum)
    if ($PurgeData) {
        Remove-Item -LiteralPath $dataRoot -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $dataRoot) { Say '    [警告] 归档区没删干净（有文件正被占用），重启后可手工删除' }
        else { Say ("    已删除归档区 $dataRoot（原 {0:N0} MB）" -f ($sz.Sum / 1MB)) }
    } else {
        Say ("    归档区 $dataRoot 保留，{0} 个文件 / {1:N0} MB（加 -PurgeData 可一并删除）" -f $sz.Count, ($sz.Sum / 1MB))
    }
}

# ---------- 6.6 通知与协议注册（v2.82 新增） ----------
# v2.82（Gemini P2-12 落地）：sbgctl 协议改写到 HKLM\Software\Classes，AUMID 与
# 开始菜单快捷方式仍在用户配置单元/用户目录。这三样以前没人清，卸载后留在系统里：
# 协议让 sbgctl: 链接继续指向已经不存在的 SbgAct.exe，AUMID 与快捷方式让"应用和
# 功能"里已经没有的程序还挂在开始菜单上。一并清掉（都是 best-effort，清不掉不阻断）。
# HKCU\...\sbgctl 是旧版（≤v2.81）写进去的影子项，HKCU 优先于 HKLM，必须删。
Say '[5.5/7] 清理通知与协议注册'
$protoKeys = @(
    'HKLM:\Software\Classes\sbgctl',
    'HKCU:\Software\Classes\sbgctl',
    'HKCU:\Software\Classes\AppUserModelId\SbgBaselineGuard.Tray'
)
foreach ($pk in $protoKeys) {
    if (Test-Path -LiteralPath $pk) {
        Remove-Item -LiteralPath $pk -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $pk) { Say "    [警告] $pk 没删掉" } else { Say "    已删除 $pk" }
    }
}
$lnkName = '系统基线保护器.lnk'
$lnkDirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs")
$userRoot = 'C:\Users'
if (Test-Path -LiteralPath $userRoot -PathType Container) {
    foreach ($u in (Get-ChildItem -LiteralPath $userRoot -Directory -ErrorAction SilentlyContinue)) {
        $lnkDirs += (Join-Path $u.FullName "AppData\Roaming\Microsoft\Windows\Start Menu\Programs")
    }
}
$lnkHit = 0
foreach ($d in $lnkDirs) {
    $l = Join-Path $d $lnkName
    if (Test-Path -LiteralPath $l) {
        Remove-Item -LiteralPath $l -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath $l)) { $lnkHit++ }
    }
}
if ($lnkHit -gt 0) { Say "    已删除 $lnkHit 个开始菜单快捷方式" } else { Say '    没有残留的开始菜单快捷方式' }

# ---------- 7. 验收 ----------
Say '[6/6] 验收'
$ok = $true
if (Get-Service -Name 'SbgFilter' -ErrorAction SilentlyContinue) { Say '    [X] 驱动服务还在'; $ok = $false } else { Say '    [OK] 驱动服务已消失' }
if (Get-Service -Name 'SbgBaselineGuard' -ErrorAction SilentlyContinue) { Say '    [X] 后台服务还在'; $ok = $false } else { Say '    [OK] 后台服务已消失' }
if (& "$S32\fltmc.exe" filters 2>$null | Select-String -SimpleMatch 'SbgFilter') { Say '    [X] 过滤链里还有 SbgFilter'; $ok = $false } else { Say '    [OK] 过滤链已干净' }
if (Test-Path -LiteralPath $drvFile) { Say '    [X] 驱动文件还在'; $ok = $false } else { Say '    [OK] 驱动文件已删除' }
$leftTask = @('SbgTray', 'SbgBootGuard', 'SbgBootEvidence', 'SbgTreeVerify', 'SbgTreeQuick', 'SbgTreeFull', 'SbgBreaker') | Where-Object { Get-ScheduledTask -TaskName $_ -ErrorAction SilentlyContinue }
if ($leftTask) { Say ('    [X] 计划任务还在：' + ($leftTask -join ',')); $ok = $false } else { Say '    [OK] 计划任务已清空' }
if (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\SbgBaselineGuard') { Say '    [X] 事件日志源还在'; $ok = $false } else { Say '    [OK] 事件日志源已注销' }
if (Test-Path -LiteralPath 'HKLM:\Software\Classes\sbgctl') { Say '    [X] sbgctl 协议注册还在'; $ok = $false } else { Say '    [OK] sbgctl 协议注册已清' }
# v2.80a（D9）：补一项"目录联接已全部还原"。以前没有这一项，redirect.ps1 崩了也报"干净"。
$residual2 = @(Get-SbgResidualLinks)
if ($residual2.Count -gt 0) {
    Say ('    [X] 还有 {0} 条目录联接未还原：' -f $residual2.Count)
    $residual2 | ForEach-Object { Say ('        ' + $_) }
    $ok = $false
} else { Say '    [OK] 目录联接已全部还原（系统级 14 条 + 用户级）' }

# 真写一次，确认系统目录真的解锁了
# v2.51（U09）：探针文件删不掉就会永久留在 System32 里（还顶着我们的名字）。
# 删失败必须报出来，不能静默留垃圾。
$probe = Join-Path $S32 'sbg_uninstall_probe.tmp'
try {
    Set-Content -LiteralPath $probe -Value 'ok' -ErrorAction Stop
    try {
        Remove-Item -LiteralPath $probe -Force -ErrorAction Stop
        Say '    [OK] System32 已可正常写入（保护确实解除）'
    } catch {
        Say ('    [X] System32 能写但探针删不掉，请手工删除：' + $probe)
        $ok = $false
    }
} catch {
    Say ('    [X] System32 仍然写不进去：' + $_.Exception.Message)
    $ok = $false
}

Say ''
if ($ok) { Say '卸载完成，干净。' } else { Say '卸载未完全成功，请重启后再运行一次本脚本；仍不行请进安全模式运行。' }


