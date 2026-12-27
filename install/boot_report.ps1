# SbgBaselineGuard boot evidence collector
# Installed as scheduled task "SbgBootEvidence" (boot trigger, 60s delay, SYSTEM)
# Reads the boot-order timeline once so it can be inspected later without rebooting.
# ASCII-only source on purpose (PS 5.1 + no BOM issues).
# NOTE: do not name helpers "H" / "W" -- "h" is the built-in Get-History alias and
# aliases beat functions, so an "H" function silently becomes Get-History.

$ErrorActionPreference = 'Continue'
$out = 'C:\SbgData\boot_report.txt'
$dir = 'C:\Program Files\SbgBaselineGuard'
$sb = New-Object System.Text.StringBuilder

function Add-Line($s) { [void]$sb.AppendLine($s) }
function Add-Section($title) { [void]$sb.AppendLine(); [void]$sb.AppendLine('== ' + $title + ' ==') }

# 让原生命令输出按 UTF-8 解码，否则 SbgCli 的中文会变成乱码
try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
    $OutputEncoding = New-Object System.Text.UTF8Encoding $false
} catch { }

$now = Get-Date
# v2.51（E68）：WMI 取不到（服务被裁剪/权限受限）时 LastBootUpTime 会是 $null，
# 后面 $boot.ToString() / ($now - $boot) 会连抛异常，整份取证报告只剩半截。
# 这里用 GetTickCount 兜底：开机时长至少是准的。
$os = $null
$boot = $null
try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop; $boot = $os.LastBootUpTime } catch { }
if (-not $boot) { $boot = $now.AddMilliseconds(-1 * [Environment]::TickCount64) }

Add-Line ('report time : ' + $now.ToString('yyyy-MM-dd HH:mm:ss'))
Add-Line ('boot time   : ' + $boot.ToString('yyyy-MM-dd HH:mm:ss'))
Add-Line ('uptime sec  : ' + [math]::Round(($now - $boot).TotalSeconds, 1))
Add-Line ('computer    : ' + $env:COMPUTERNAME)
Add-Line ('os          : ' + $(if ($os) { $os.Caption + ' ' + $os.Version } else { 'WMI unavailable' }))

Add-Section '1. registry start type (1=SYSTEM_START 2=AUTO 3=MANUAL)'
foreach ($n in 'SbgBaselineGuard', 'SbgFilter') {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$n"
    if (Test-Path $k) {
        $p = Get-ItemProperty $k
        Add-Line ("{0,-18} Start={1} Type={2} Group={3} Depend={4}" -f $n, $p.Start, $p.Type, $p.Group, ($p.DependOnService -join ','))
    } else { Add-Line "$n : service key missing" }
}

Add-Section '2. service / driver state'
foreach ($n in 'SbgBaselineGuard', 'SbgFilter') {
    $s = Get-Service -Name $n -ErrorAction SilentlyContinue
    if ($s) { Add-Line ("{0,-18} {1}" -f $n, $s.Status) } else { Add-Line "$n : NOT INSTALLED" }
}

Add-Section '3. process start vs boot (proves who started it, and how long after boot)'
$procs = Get-CimInstance Win32_Process -Filter "Name='SbgService.exe'" -ErrorAction SilentlyContinue
if ($procs) {
    foreach ($p in $procs) {
        Add-Line ("pid={0} started={1} (+{2}s after boot) ppid={3} thread={4}" -f `
            $p.ProcessId, $p.CreationDate.ToString('HH:mm:ss'), [math]::Round(($p.CreationDate - $boot).TotalSeconds, 1), $p.ParentProcessId, $p.ThreadCount)
    }
} else { Add-Line 'SbgService.exe NOT RUNNING' }

Add-Section '4. filter manager'
$fl = & fltmc filters 2>&1 | Out-String
foreach ($line in ($fl -split "`r?`n")) { if ($line -match 'SbgFilter|Frame|---') { Add-Line $line.Trim() } }

Add-Section '5. system event log since boot (Sbg related + 7026 boot-driver list)'
Get-WinEvent -FilterHashtable @{LogName = 'System'; StartTime = $boot} -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'Sbg' -or $_.Id -eq 7026 } |
    Sort-Object TimeCreated |
    ForEach-Object {
        $m = ($_.Message -replace "`r?`n", ' ') -replace '\s+', ' '
        if ($m.Length -gt 200) { $m = $m.Substring(0, 200) }
        Add-Line ("{0:HH:mm:ss} (+{1}s) [{2}] {3}" -f $_.TimeCreated, [math]::Round(($_.TimeCreated - $boot).TotalSeconds, 0), $_.Id, $m)
    }

Add-Section '6. application event log (SbgBaselineGuard provider, first 20 since boot)'
Get-WinEvent -FilterHashtable @{LogName = 'Application'; ProviderName = 'SbgBaselineGuard'; StartTime = $boot} -ErrorAction SilentlyContinue |
    Sort-Object TimeCreated | Select-Object -First 20 |
    ForEach-Object {
        $m = ($_.Message -replace "`r?`n", ' ')
        Add-Line ("{0:HH:mm:ss} (+{1}s) [{2}] {3}" -f $_.TimeCreated, [math]::Round(($_.TimeCreated - $boot).TotalSeconds, 0), $_.Id, $m)
    }

Add-Section '7. SbgCli status'
$cli = Join-Path $dir 'SbgCli.exe'
if (Test-Path $cli) {
    $txt = & $cli status 2>&1 | Out-String
    Add-Line ($txt.TrimEnd())
} else { Add-Line 'SbgCli.exe missing' }

Add-Section '8. seal registry'
$sk = 'HKLM:\SOFTWARE\SbgBaselineGuard\Seal'
if (Test-Path $sk) {
    $sp = Get-ItemProperty $sk
    Add-Line ("State={0} Items={1} Bad={2} VerifiedAt={3}" -f $sp.State, $sp.Items, $sp.Bad, $sp.VerifiedAt)
    Add-Line ("Seal={0}" -f $sp.Seal)
    Add-Line ("FirstBad={0}" -f $sp.FirstBad)
} else { Add-Line 'seal key missing' }

Add-Section '9. cache junctions (link -> target)'
$paths = @(
    'C:\Windows\Temp',
    'C:\Windows\Prefetch',
    'C:\Windows\SoftwareDistribution\Download',
    'C:\Windows\Logs',
    'C:\Windows\Minidump',
    'C:\ProgramData\Microsoft\Windows\WER',
    'C:\Users\Administrator\AppData\Local\Temp',
    'C:\Users\Administrator\AppData\Local\Microsoft\Windows\INetCache',
    'C:\Users\Administrator\AppData\Local\CrashDumps'
)
foreach ($j in $paths) {
    $i = Get-Item -LiteralPath $j -Force -ErrorAction SilentlyContinue
    if ($i -and $i.LinkType) { Add-Line ("{0} -> {1}" -f $i.FullName, ($i.Target -join ',')) }
    elseif ($i) { Add-Line ("{0} : NOT A JUNCTION (real folder)" -f $i.FullName) }
    else { Add-Line ("{0} : missing" -f $j) }
}

Add-Section '10. service log tail (last 40 lines)'
$lg = Join-Path $dir 'SbgService.log'
# E68：日志是追加写的，原来用 -TotalCount 40 取的是"建服务那天的最前 40 行"，
# 每次取证都看不到这次开机发生了什么。改为取尾部，并带上文件大小与最后写入时间。
if (Test-Path $lg) {
    $li = Get-Item -LiteralPath $lg
    Add-Line ('log size = {0} bytes, last write = {1}' -f $li.Length, $li.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
    Get-Content -LiteralPath $lg -Tail 40 | ForEach-Object { Add-Line $_ }
} else { Add-Line 'log missing' }

Add-Section '11. scheduled tasks'
foreach ($t in 'SbgTray', 'SbgBootGuard', 'SbgBootEvidence', 'SbgTreeVerify') {
    $i = Get-ScheduledTaskInfo -TaskName $t -ErrorAction SilentlyContinue
    if ($i) { Add-Line ("{0,-16} last={1} result=0x{2:X}" -f $t, $i.LastRunTime, $i.LastTaskResult) }
    else { Add-Line "$t : task missing" }
}

Add-Section '12. disk usage of SbgData'
$d = Get-ChildItem 'C:\SbgData' -Recurse -Force -ErrorAction SilentlyContinue |
    Measure-Object -Property Length -Sum
$dsum = 0
if ($d -and $d.Sum) { $dsum = $d.Sum }
Add-Line ("C:\SbgData total = {0} MB in {1} files" -f [math]::Round($dsum / 1MB, 1), $d.Count)

Add-Section '13. driver image (ImagePath is what actually loads; install-dir copy is only a reference)'
$sys = $null
try {
    $img = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\SbgFilter' -Name ImagePath -ErrorAction Stop).ImagePath
    $sys = $img
    if ($sys -like '\SystemRoot\*') { $sys = Join-Path $env:SystemRoot ($sys.Substring(12)) }
    elseif ($sys -like '\??\*') { $sys = $sys.Substring(4) }
    elseif ($sys -like 'System32\*') { $sys = Join-Path $env:SystemRoot $sys }
    elseif ($sys -notmatch '^[A-Za-z]:') { $sys = Join-Path $env:SystemRoot $sys }
    Add-Line ('ImagePath = ' + $img)
} catch { Add-Line 'ImagePath : read failed' }
if ($sys -and (Test-Path -LiteralPath $sys)) {
    $di = Get-Item -LiteralPath $sys
    Add-Line ('loaded file = ' + $di.FullName)
    Add-Line ('size   = {0} bytes' -f $di.Length)
    Add-Line ('mtime  = ' + $di.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
    Add-Line ('sha256 = ' + (Get-FileHash -LiteralPath $sys -Algorithm SHA256).Hash)
} else { Add-Line 'driver image missing at ImagePath' }
$pkg = Join-Path $dir 'SbgFilter.sys'
if (Test-Path -LiteralPath $pkg) {
    Add-Line ('install-dir copy size = {0} bytes, sha256 = {1}' -f (Get-Item -LiteralPath $pkg).Length,
              (Get-FileHash -LiteralPath $pkg -Algorithm SHA256).Hash)
}
$alt = (& fltmc filters 2>&1 | Out-String) -split "`r?`n" | Where-Object { $_ -match 'SbgFilter' }
foreach ($a in $alt) { Add-Line ('loaded = ' + $a.Trim()) }

Add-Section '14. pending file rename (staged driver swap, applied by SMSS at next boot)'
$sm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
$pfro = (Get-ItemProperty -Path $sm -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
if ($pfro) {
    $k2 = 0
    foreach ($e in $pfro) { Add-Line ('[{0}] {1}' -f $k2, $e); $k2++ }
} else { Add-Line '(none)' }

# E68：SbgData 不存在（未装/被清）时 WriteAllText 会直接抛，任务记为失败且不留任何东西。
try {
    $od = Split-Path -Parent $out
    if (-not (Test-Path -LiteralPath $od)) { New-Item -ItemType Directory -Path $od -Force | Out-Null }
    [IO.File]::WriteAllText($out, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
} catch {
    try {
        $alt = Join-Path $env:TEMP 'boot_report.txt'
        [IO.File]::WriteAllText($alt, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
    } catch { }
}
