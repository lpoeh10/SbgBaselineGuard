# SbgBaselineGuard boot circuit breaker (v2.21)
# Installed as scheduled task "SbgBreaker" (boot trigger, 0 delay, SYSTEM).
# Purpose: the new minifilter code (full-tree read-only + hardlink deny) may crash a
# machine it has never run on. A crash means reboot -> same driver -> same crash.
# With nobody at the keyboard that is an endless reboot loop, so:
#   - every boot this script bumps Attempt (and clears Healthy, which the service
#     writes back only after 2 minutes of clean runtime);
#   - if three consecutive boots never reached that health mark, it disables both
#     the filter driver and the service (Start=demand) and leaves a big note in
#     C:\SbgData\BOOT_BREAKER.txt.
# Restore afterwards:  sc config SbgFilter start= system
#                      sc config SbgBaselineGuard start= auto
#                      sc start SbgBaselineGuard
# ASCII only on purpose: PS 5.1 reads BOM-less files as ANSI, Chinese would garble.

$ErrorActionPreference = 'Continue'
$Key = 'HKLM:\SOFTWARE\SbgBaselineGuard\Boot'
$Log = 'C:\SbgData\boot_breaker.log'
$Note = 'C:\SbgData\BOOT_BREAKER.txt'

function Say($s) {
    $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $s
    if (Test-Path 'C:\SbgData') { Add-Content -LiteralPath $Log -Value $line -Encoding UTF8 }
}

if (-not (Test-Path 'C:\SbgData')) { New-Item -ItemType Directory 'C:\SbgData' -Force | Out-Null }
if (-not (Test-Path $Key)) { New-Item -Path $Key -Force | Out-Null }

$p = Get-ItemProperty -Path $Key -ErrorAction SilentlyContinue
$attempt = 0
$healthy = 0
if ($p) {
    if ($null -ne $p.Attempt) { $attempt = [int]$p.Attempt }
    if ($null -ne $p.Healthy) { $healthy = [int64]$p.Healthy }
}

# A health mark from the previous session means that session survived: start over.
if ($healthy -gt 0) { $attempt = 0 }

New-ItemProperty -Path $Key -Name Healthy -PropertyType DWord -Value 0 -Force | Out-Null
$attempt = $attempt + 1
New-ItemProperty -Path $Key -Name Attempt -PropertyType DWord -Value $attempt -Force | Out-Null
Say ("boot: attempt=" + $attempt + " (previous healthy=" + $healthy + ")")

if ($attempt -ge 3) {
    # v2.51（E63）：熔断后把 Attempt 归零。
    # 不归零的话，之后每次开机都会再"触发"一次：日志每次多三条、
    # BOOT_BREAKER.txt 每次被重写，用户翻日志时看不出"到底是哪一次断的"。
    New-ItemProperty -Path $Key -Name Attempt -PropertyType DWord -Value 0 -Force | Out-Null
    Say 'three consecutive boots without a health mark -> tripping breaker'
    # v2.74j（B5）：原来三条 sc.exe 全部丢进 Out-Null，返回码非 0 也没人知道，
    # 熔断"完成"其实可能一项都没改成。现在逐条查 $LASTEXITCODE 并把失败原因写进日志。
    & sc.exe config SbgBaselineGuard start= demand | Out-Null
    if ($LASTEXITCODE -ne 0) { Say ("  [warn] sc config SbgBaselineGuard start= demand failed, rc=" + $LASTEXITCODE) }
    & sc.exe config SbgFilter start= demand | Out-Null
    if ($LASTEXITCODE -ne 0) { Say ("  [warn] sc config SbgFilter start= demand failed, rc=" + $LASTEXITCODE) }
    & sc.exe stop SbgBaselineGuard | Out-Null
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1062) {
        # 1062 = ERROR_SERVICE_NOT_ACTIVE，本来就没跑，不算失败
        Say ("  [warn] sc stop SbgBaselineGuard failed, rc=" + $LASTEXITCODE)
    }
    $msg = @(
        'SbgBaselineGuard boot breaker tripped at ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'),
        '',
        'Three boots in a row never reached the two-minute health mark, so the filter',
        'driver and the service were both switched to Start=demand (manual). The machine stays bootable.',
        '',
        'To bring it back:',
        '  sc config SbgFilter start= system',
        '  sc config SbgBaselineGuard start= auto',
        '  sc start SbgBaselineGuard',
        '',
        'Please save the last 200 lines of SbgService.log and any dump file first.',
        'Attempt counter lives at HKLM\SOFTWARE\SbgBaselineGuard\Boot\Attempt.'
    )
    Set-Content -LiteralPath $Note -Value $msg -Encoding UTF8
} else {
    Say 'ok'
}


