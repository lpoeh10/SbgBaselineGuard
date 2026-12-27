<#
    SbgBaselineGuard 验收自测（v2.14）
    用例覆盖"微软签名放行 / 非微软拒绝 / 临时解锁可控 / 封章可用"。

    A1 wevtutil.exe（微软签名、非借壳名单）导出事件日志到 System32   -> 期望：文件生成
    A2 powershell.exe（借壳名单内）删除该文件                        -> 期望：错误 19
    B  SbgCli.exe testwrite（自签，非微软）写 System32                -> 期望：错误 19
    C  临时解锁 1 分钟 -> powershell 写入 -> protect on -> 再写         -> 期望：成功 / 19
    D  封章根级校验 + 单文件按需校验                                  -> 期望：完好 / 一致

    只读检查，不修改 hostlist，不重启服务；临时解锁窗口只用来清理探针文件。
    用法： powershell -ExecutionPolicy Bypass -File .\selftest.ps1
#>

$ErrorActionPreference = 'Continue'

$Root   = Join-Path $env:ProgramFiles 'SbgBaselineGuard'
$Cli    = Join-Path $Root 'SbgCli.exe'
$Probe  = Join-Path $env:SystemRoot 'System32\sbg_selftest.evtx'
function Hdr($t) { Write-Host ''; Write-Host "=== $t ===" -ForegroundColor Cyan }
function CliText($a) { (& $Cli @a 2>&1 | Out-String).Trim() }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Try-Write($dir) {
    # 每次用全新文件名，避免"先删再写"里的删除动作干扰判定
    $path = Join-Path $dir ("sbg_selftest_" + [guid]::NewGuid().ToString('N').Substring(0, 8) + ".tmp")
    try {
        [IO.File]::WriteAllText($path, "selftest $(Get-Date -Format o)")
        return @{ ok = $true; code = 0; path = $path }
    } catch {
        # MethodInvocationException 的 HResult 是 0x80131501，真正的 19 在内层
        $w = 0
        if ($_.Exception.InnerException) { $w = $_.Exception.InnerException.HResult -band 0xFFFF }
        if ($w -eq 0) { $w = $_.Exception.HResult -band 0xFFFF }
        return @{ ok = $false; code = $w; path = $path }
    }
}

if (-not (Test-Admin)) { Write-Host "需要管理员权限运行" -ForegroundColor Red; exit 1 }
if (-not (Test-Path $Cli)) { Write-Host "未找到 $Cli" -ForegroundColor Red; exit 1 }

$results = New-Object System.Collections.ArrayList
function Record($name, $expect, $actual, $pass, $note) {
    [void]$results.Add([pscustomobject]@{
        用例 = $name; 期望 = $expect; 实测 = $actual
        结果 = $(if ($pass) { 'PASS' } else { 'FAIL' }); 备注 = $note
    })
}

Hdr '环境'
Write-Host (CliText @('status'))

# ---------- A1 微软签名放行 ----------
Hdr 'A1 微软签名工具写 System32（wevtutil epl）'
if (Test-Path $Probe) { & $Cli protect off 1 | Out-Null; Start-Sleep -Milliseconds 500; Remove-Item $Probe -Force -ErrorAction SilentlyContinue; & $Cli protect on | Out-Null; Start-Sleep -Milliseconds 400 }
$t0 = Get-Date
& "$env:SystemRoot\System32\wevtutil.exe" epl System $Probe 2>&1 | Out-Null
$ms = [int]((Get-Date) - $t0).TotalMilliseconds
$made = Test-Path $Probe
if ($made) {
    $kb = [int]((Get-Item $Probe).Length / 1KB)
    Record 'A1 微软签名放行' '生成文件' "生成 ${kb}KB，${ms}ms" $true 'wevtutil 微软签名且不在借壳名单'
} else {
    Record 'A1 微软签名放行' '生成文件' "未生成（${ms}ms）" $false '检查 legacy 口径与借壳名单'
}

# ---------- A2 借壳名单内拒绝 ----------
Hdr 'A2 借壳名单内的 powershell.exe 删除该文件'
$delErr = $null
try {
    if ($made) { Remove-Item $Probe -Force -ErrorAction Stop }
    else { $delErr = 'no-file' }
} catch {
    $delErr = $_.Exception.HResult -band 0xFFFF
}
$delDenied = ($delErr -eq 19)
Record 'A2 借壳进程不能改' '错误 19' $(if ($delDenied) { '错误 19' } elseif ($delErr -eq 'no-file') { '无文件可删' } else { "其他($delErr)" }) $delDenied 'cmd/powershell 在名单内，删除同样被拒'

# ---------- B 非微软签名 ----------
Hdr 'B 非微软签名进程写 System32（SbgCli.exe testwrite）'
$bText = CliText @('testwrite')
Write-Host $bText
$bPass = ($bText -match '错误\s*19\b')
Record 'B 非微软拒绝' '错误 19' $(if ($bPass) { '错误 19' } else { ($bText -split "`n")[0] }) $bPass 'ERROR_WRITE_PROTECT＝介质写保护语义'

# ---------- C 临时解锁窗口 ----------
Hdr 'C 临时解锁窗口'
Write-Host (CliText @('protect', 'off', '1'))
Start-Sleep -Milliseconds 600
$cOpen = (Try-Write (Join-Path $env:SystemRoot 'System32'))
Write-Host ("解锁期内写入：" + $(if ($cOpen.ok) { '成功' } else { "拒绝($($cOpen.code))" }))
if ($cOpen.ok) { Remove-Item $cOpen.path -Force -ErrorAction SilentlyContinue }
if (Test-Path $Probe) { Remove-Item $Probe -Force -ErrorAction SilentlyContinue }
Write-Host (CliText @('protect', 'on'))
Start-Sleep -Milliseconds 600
$cClosed = (Try-Write (Join-Path $env:SystemRoot 'System32'))
Write-Host ("回封后写入：" + $(if ($cClosed.ok) { '成功' } else { "拒绝($($cClosed.code))" }))
if ($cClosed.ok) {
    & $Cli protect off 1 | Out-Null; Start-Sleep -Milliseconds 500
    Remove-Item $cClosed.path -Force -ErrorAction SilentlyContinue
    & $Cli protect on | Out-Null
}
Record 'C1 解锁期内可写' '成功' $(if ($cOpen.ok) { '成功' } else { "拒绝($($cOpen.code))" }) $cOpen.ok '窗口打开后应放行'
Record 'C2 回封后重新只读' '错误 19' $(if ($cClosed.ok) { '仍可写' } else { "错误 $($cClosed.code)" }) (-not $cClosed.ok -and $cClosed.code -eq 19) 'protect on 立即生效，不用等超时'

# ---------- D 封章 ----------
Hdr 'D 封章'
$d1 = CliText @('seal', 'verify', 'root')
Write-Host $d1
$dOk = ($d1 -match '完好')
Write-Host ''
$d2 = CliText @('seal', 'check', 'System32\ntdll.dll')
Write-Host $d2
$d2Ok = ($d2 -match '一致')
Record 'D1 根级封章' '完好' $(if ($dOk) { '完好' } else { '异常' }) $dOk '根值覆盖 18 项核心二进制'
Record 'D2 单文件按需校验' '一致' $(if ($d2Ok) { '一致' } else { '异常' }) $d2Ok 'ntdll.dll 叶子哈希与封章一致'


# ---------- E 硬链接（v2.15 新增）----------
Hdr 'E 硬链接'
$payload = 'C:\SbgData\hl_selftest.txt'
Set-Content -Path $payload -Value 'hardlink probe' -Encoding ascii
$link = Join-Path $env:SystemRoot ('System32\sbg_hl_{0}.tmp' -f $PID)
cmd /c "mklink /H `"$link`" `"$payload`" >nul 2>&1"
$eMade = Test-Path $link
Write-Host ("保护目录内建硬链接：" + $(if ($eMade) { '成功（可被用来植入内容）' } else { '被拒' }))
if ($eMade) {
    & $Cli protect off 1 | Out-Null; Start-Sleep -Milliseconds 500
    Remove-Item $link -Force -ErrorAction SilentlyContinue
    & $Cli protect on | Out-Null
}
Remove-Item $payload -Force -ErrorAction SilentlyContinue
Record 'E 硬链接不能凭空造文件' '被拒' $(if ($eMade) { '成功' } else { '被拒' }) (-not $eMade) 'FileLinkInformation 走 SET_INFORMATION，需单独判定目的地'

# ---------- F 封章增删可逆（v2.18 新增）----------
# 加一项再删掉，根值必须回到原值；回不去就说明 Merkle 拼接顺序不稳定，跨版本会误报。
Hdr 'F 封章增删'
$rootBefore = (& $Cli seal verify root | Out-String)
$snap = [regex]::Match($rootBefore, '([0-9a-f]{64})').Groups[1].Value
& $Cli protect off 1 | Out-Null; Start-Sleep -Milliseconds 400
$fAdd = (& $Cli seal add 'System32\drivers\etc\hosts' | Out-String)
$fDel = (& $Cli seal del 'System32\drivers\etc\hosts' | Out-String)
Start-Sleep -Milliseconds 300
& $Cli protect on | Out-Null
$rootAfter = (& $Cli seal verify root | Out-String)
$snap2 = [regex]::Match($rootAfter, '([0-9a-f]{64})').Groups[1].Value
# v2.51（E46）：原来在失败分支里直接 $snap.Substring(0,8)，
# 而 $snap 为空（seal verify root 没打出哈希）恰恰是最常见的失败原因之一 ——
# 于是"报错"本身把脚本打断，后面的结果表一行都看不到。这里先取安全缩写。
$snapA = if ($snap)  { $snap.Substring(0, 8) }  else { '(无)' }
$snapB = if ($snap2) { $snap2.Substring(0, 8) } else { '(无)' }
$fOk = ($fAdd -match '加入成功') -and ($fDel -match '移出成功') -and $snap -and ($snap -eq $snap2)
Record 'F 封章增删可逆' '根值不变' $(if ($fOk) { '一致' } else { "不一致（$snapA→$snapB）" }) $fOk 'seal add/del 后重算的根必须回到原值'

Hdr '结果'
$results | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
$arr = @($results | Where-Object { $_.结果 -eq 'FAIL' })
if ($arr.Count -eq 0) { Write-Host "全部通过（$($results.Count)/$($results.Count)）" -ForegroundColor Green; exit 0 }
Write-Host "$($arr.Count) 项未通过：" -ForegroundColor Red
$arr | ForEach-Object { Write-Host ("  - " + $_.用例) }
exit 2
