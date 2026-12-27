<#
    整树生效核对（v2.14 首次带新驱动重启后运行）
    目的：用一个脚本回答"整树到底生效了没有"。

    检查项：
      P1 驱动 ABI        —— 服务日志里不应再出现"整树保护待生效"
      P2 保护路径条数    —— 应从 9 变成 13 上下
      P3 加载的驱动文件  —— System32\drivers\SbgFilter.sys 的 sha256 / 大小
      P4 整树拦截        —— 非微软进程写 C:\Program Files\SbgProbe\ -> 期望 19
      P5 整树拦截(Win)   —— 非微软进程写 C:\Windows\Media\      -> 期望 19
      P6 运行时可变区    —— 非微软进程写 C:\Windows\Temp\       -> 期望成功（豁免）
      P7 微软签名放行    —— wevtutil 导出到 C:\Windows\Media\    -> 期望成功
      P8 封章            —— seal verify root                    -> 期望完好

    输出文件名: C:\SbgData\tree_verify.txt
    手动运行:   powershell -ExecutionPolicy Bypass -File C:\SbgData\verify_fulltree.ps1
#>

$ErrorActionPreference = 'Continue'
$Out   = 'C:\SbgData\tree_verify.txt'
$Root  = Join-Path $env:ProgramFiles 'SbgBaselineGuard'
$Cli   = Join-Path $Root 'SbgCli.exe'
$Log   = Join-Path $Root 'SbgService.log'
$Sys   = Join-Path $env:SystemRoot 'System32\drivers\SbgFilter.sys'

function W($t) { $t | Out-File -FilePath $Out -Append -Encoding UTF8; Write-Host $t }
function Hdr($t) { W ''; W ("=== " + $t + " ===") }

if (-not (Test-Path 'C:\SbgData')) { New-Item -ItemType Directory 'C:\SbgData' -Force | Out-Null }
Set-Content -Path $Out -Value ("整树生效核对 " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + "  主机 " + $env:COMPUTERNAME) -Encoding UTF8

$rows = New-Object System.Collections.ArrayList
function Rec($id, $item, $expect, $actual, $pass) {
    [void]$rows.Add([pscustomobject]@{ 项 = $id; 内容 = $item; 期望 = $expect; 实测 = $actual; 结果 = $(if ($pass) { 'PASS' } else { 'FAIL' }) })
}

# 只读探测：用 powershell（在借壳名单内 -> 应被拒）写文件
function Probe($dir, $tag) {
    $p = Join-Path $dir ("sbg_" + $tag + "_" + [guid]::NewGuid().ToString('N').Substring(0, 6) + ".tmp")
    try { [IO.File]::WriteAllText($p, "x"); return @{ ok = $true; path = $p } }
    catch {
        $w = 0
        if ($_.Exception.InnerException) { $w = $_.Exception.InnerException.HResult -band 0xFFFF }
        if ($w -eq 0) { $w = $_.Exception.HResult -band 0xFFFF }
        return @{ ok = $false; code = $w; path = $p }
    }
}

Hdr 'P1-P3 驱动与策略'
$status = (& $Cli status 2>&1 | Out-String)
W $status.Trim()

$m = [regex]::Match($status, '保护路径\s*:\s*(\d+)\s*条')
$cnt = if ($m.Success) { [int]$m.Groups[1].Value } else { -1 }
Rec 'P2' '保护路径条数' '>=12（整树）' "$cnt 条" ($cnt -ge 12)

$pending = ''
if (Test-Path $Log) {
    $tail = Get-Content $Log -Encoding UTF8 -Tail 200
    $pending = ($tail | Select-String -Pattern '整树保护待生效' | Select-Object -Last 1)
}
Rec 'P1' '驱动能力位是否足够' '日志无"整树保护待生效"' $(if ($pending) { '仍有该行（驱动还是旧的）' } else { '无' }) (-not $pending)

if (Test-Path $Sys) {
    $fi = Get-Item $Sys
    $h = (Get-FileHash $Sys -Algorithm SHA256).Hash
    W ("  已加载驱动文件: {0} B / {1}" -f $fi.Length, $h)
    # v2.51（E64）：这里原来硬编码 "55264（v2.22 驱动）"，只要驱动重新编译过，
    # 这一项就必然 FAIL —— 一个永远报错的检查项，比没有检查更糟（人会开始忽略它）。
    # 改成"在位 + 体积在合理区间"，具体版本号交给 P1 的 ABI 判断和上方打印的哈希。
    Rec 'P3' 'SbgFilter.sys 在位与体积' '存在且 >40 KB' "$($fi.Length) B" ($fi.Length -gt 40960)
} else {
    Rec 'P3' 'SbgFilter.sys 存在' '存在' '缺失' $false
}

Hdr 'P4-P7 目录级行为'
$pf = Probe $env:ProgramFiles 'pf'
Rec 'P4' '非微软写 Program Files' '错误 19' $(if ($pf.ok) { '写入成功' } else { "错误 $($pf.code)" }) (-not $pf.ok)
if ($pf.ok) { W ("  注意：写入成功，路径 " + $pf.path) }

$wm = Probe (Join-Path $env:SystemRoot 'Media') 'media'
Rec 'P5' '非微软写 Windows\Media' '错误 19' $(if ($wm.ok) { '写入成功' } else { "错误 $($wm.code)" }) (-not $wm.ok)

$tp = Probe (Join-Path $env:SystemRoot 'Temp') 'temp'
Rec 'P6' '非微软写 Windows\Temp（豁免区）' '成功' $(if ($tp.ok) { '成功' } else { "错误 $($tp.code)" }) $tp.ok
if ($tp.ok) { Remove-Item $tp.path -Force -ErrorAction SilentlyContinue }

$ev = Join-Path $env:SystemRoot 'Media\sbg_tree.evtx'
if (Test-Path $ev) { & $Cli protect off 1 | Out-Null; Start-Sleep -Milliseconds 500; Remove-Item $ev -Force -ErrorAction SilentlyContinue; & $Cli protect on | Out-Null; Start-Sleep -Milliseconds 400 }
& (Join-Path $env:SystemRoot 'System32\wevtutil.exe') epl System $ev 2>&1 | Out-Null
$evOk = Test-Path $ev
Rec 'P7' '微软签名写 Windows\Media' '成功' $(if ($evOk) { '成功' } else { '被拒' }) $evOk
if ($evOk) { & $Cli protect off 1 | Out-Null; Start-Sleep -Milliseconds 500; Remove-Item $ev -Force -ErrorAction SilentlyContinue; & $Cli protect on | Out-Null }

Hdr 'P8 封章'
$seal = (& $Cli seal verify root 2>&1 | Out-String)
W $seal.Trim()
Rec 'P8' '封章根级校验' '完好' $(if ($seal -match '完好') { '完好' } else { '异常' }) ($seal -match '完好')

Hdr '上下文（版本 / 审计）'
foreach ($n in @('SbgService.exe','SbgCli.exe','SbgPanel.exe')) {
    $f = Join-Path $Root $n
    if (Test-Path $f) { $fi = Get-Item $f; W ("  {0,-16} {1,8} B  {2}" -f $n, $fi.Length, (Get-FileHash $f -Algorithm SHA256).Hash.Substring(0,16)) }
}
$sk = Get-ItemProperty 'HKLM:\SOFTWARE\SbgBaselineGuard\Seal' -ErrorAction SilentlyContinue
if ($sk) {
    $at = if ($sk.LastAuditAt) { ([datetimeoffset]::FromUnixTimeSeconds([int64]$sk.LastAuditAt)).LocalDateTime.ToString('MM-dd HH:mm') } else { '—' }
    W ("  上次维护审计    {0}  改动 {1} 项  {2}" -f $at, $(if ($null -ne $sk.LastAuditChanged) { $sk.LastAuditChanged } else { 0 }), $sk.LastAuditList)
}
fltmc filters 2>&1 | Select-String 'SbgFilter' | ForEach-Object { W ("  过滤器          " + $_.Line.Trim()) }

Hdr '结论'
$txt = ($rows | Format-Table -AutoSize | Out-String -Width 200)
W $txt
$fail = @($rows | Where-Object { $_.结果 -eq 'FAIL' })
if ($fail.Count -eq 0) { W ("全部通过（" + $rows.Count + "/" + $rows.Count + "）") }
else { W ("未通过 " + $fail.Count + " 项：" + (($fail | ForEach-Object { $_.项 }) -join ', ')) }
W ("结束 " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))

# PFRO_CLEAN: 新驱动已就位后，清掉 PendingFileRenameOperations 里遗留的 Sbg 条目
try {
  $key='HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
  $q=(Get-ItemProperty $key -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations
  if ($q -and ($q.Count -gt 0) -and ($q.Count % 2 -eq 0)) {
    $drv="$env:SystemRoot\System32\drivers\SbgFilter.sys"
    $ok = (Test-Path $drv) -and ((Get-Item $drv).Length -gt 40960)
    if ($ok) {
      $keep=New-Object System.Collections.Generic.List[string]
      # v2.51（E65）：与卸载脚本同一处错误——按"源或目的"匹配 Sbg，
      # 而删除型条目的目的名本来就是空串，条目一旦错位就会误删别人的排队项。
      # 只按源路径匹配；条目数不是偶数就整段不碰。
      for($i=0;$i+1 -lt $q.Count;$i+=2){
        if ($q[$i] -match 'Sbg') { continue }
        $keep.Add($q[$i]); $keep.Add($q[$i+1])
      }
      if ($keep.Count -gt 0) {
        Set-ItemProperty $key -Name PendingFileRenameOperations -Value ([string[]]$keep.ToArray()) -Type MultiString
      } else {
        Remove-ItemProperty $key -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
      }
      "PFRO_CLEAN: 已清除 Sbg 遗留条目（新驱动 $((Get-Item $drv).Length) B 在位）" | Out-File -FilePath 'C:\SbgData\tree_verify.txt' -Append -Encoding UTF8
    }
  }
} catch { }