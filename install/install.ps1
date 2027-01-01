#===========================================================================
#  install.ps1  -  系统基线保护器 · 部署到本机（或测试机）
#---------------------------------------------------------------------------
#  做四件事：
#    1. 检查/可选开启 testsigning（未开启时驱动必然 0xC0000428）
#    2. 拷文件到 %ProgramFiles%\SbgBaselineGuard
#    3. 用 sc 注册 minifilter（含 altitude 389980）并启动
#    4. 注册并启动后台服务 SbgBaselineGuard
#
#  用法：
#    powershell -ExecutionPolicy Bypass -File install\install.ps1
#    powershell -ExecutionPolicy Bypass -File install\install.ps1 -EnableTestSigning
#    powershell -ExecutionPolicy Bypass -File install\install.ps1 -Uninstall
#===========================================================================
param(
    [switch]$EnableTestSigning,
    [switch]$Uninstall,
    [switch]$SkipDriver,
    [switch]$DemandStart,     # 默认服务随系统自动启动(start=auto=2)；加这个才改成按需加载
    [switch]$SkipDisk,        # 不安装磁盘层写保护（SbgDiskFilter）；默认随装
    [ValidateSet(0, 1, 2)][int]$DiskPolicy = 1,   # 磁盘层策略：1=拦截（默认，防彩虹猫） 2=审计 0=关
    [ValidateSet(0, 1)][int]$DiskVolumeWrite = 1  # 裸卷写（\\.\C:）是否一并拦
)

$ErrorActionPreference = 'Stop'

# 有些环境（沙箱 / 精简 PATH）里没有 System32，脚本内部统一靠绝对路径调用系统工具
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\Wbem;" + $env:PATH
$root  = Split-Path -Parent $MyInvocation.MyCommand.Path
$root  = Split-Path -Parent $root
$bin   = Join-Path $root 'bin'
$dest  = Join-Path $env:ProgramFiles 'SbgBaselineGuard'
$drv   = Join-Path $env:SystemRoot 'System32\drivers\SbgFilter.sys'

function Need-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw '请以管理员身份运行'
    }
}
Need-Admin

# 删计划任务：schtasks 删不存在的任务会往 stderr 写 ERROR，
# 在 $ErrorActionPreference='Stop' 下会被当成 NativeCommandError 直接中断整个脚本
# （2>&1 | Out-Null 拦不住，stderr 仍被转成错误记录）→ 交给 cmd.exe 吞掉 stderr，且先查存在性。
function Remove-SbgTask([string]$name) {
    Import-Module ScheduledTasks -ErrorAction SilentlyContinue
    if (-not (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) { return }
    & "$env:SystemRoot\System32\cmd.exe" /c "schtasks /delete /tn `"$name`" /f >nul 2>&1" | Out-Null
}

#------------------------------ 卸载 --------------------------------------
if ($Uninstall) {
    Write-Host '== 卸载 ==' -ForegroundColor Cyan
    Remove-SbgTask 'SbgTray'
    Remove-SbgTask 'SbgBootGuard'
    Remove-Item -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\SbgBaselineGuard' -Recurse -Force -ErrorAction SilentlyContinue
    Get-Process SbgTray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    # 还原机器 TEMP/TMP（缓存重定向的机器级部分），否则卸载后临时目录还指着 C:\SbgData
    $bak = 'HKLM:\SOFTWARE\SbgBaselineGuard'
    if (Test-Path $bak) {
        $ot = (Get-ItemProperty -Path $bak -Name OrigTemp -ErrorAction SilentlyContinue).OrigTemp
        $op = (Get-ItemProperty -Path $bak -Name OrigTmp  -ErrorAction SilentlyContinue).OrigTmp
        $envKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
        if ($ot) { Set-ItemProperty -Path $envKey -Name TEMP -Value $ot }
        if ($op) { Set-ItemProperty -Path $envKey -Name TMP  -Value $op }
        Remove-Item -Path $bak -Recurse -Force -ErrorAction SilentlyContinue
    }
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Google\Chrome' -Name DiskCacheDir -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -Name DiskCacheDir -ErrorAction SilentlyContinue
    sc.exe stop SbgBaselineGuard 2>$null | Out-Null
    sc.exe delete SbgBaselineGuard 2>$null | Out-Null
    if (-not $SkipDriver) {
        # v2.51（E77）：minifilter 不能用 SCM 停（sc stop 常见 1051/1052），
        # 必须先 fltmc unload 把它从过滤链上摘下来，否则下面的文件删除会静默失败，
        # 驱动留在 System32\drivers 里，重启后照样被加载。
        & fltmc.exe unload SbgFilter 2>$null | Out-Null
        sc.exe stop SbgFilter 2>$null | Out-Null
        Start-Sleep -Milliseconds 800
        sc.exe delete SbgFilter 2>$null | Out-Null
        Remove-Item -LiteralPath $drv -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $drv) {
            Write-Host "  驱动文件仍被占用：$drv（重启后再删，或手动 fltmc unload SbgFilter）" -ForegroundColor Yellow
        }
    }
    if (-not $SkipDisk) {
        # 磁盘层：先从两个设备安装类的 UpperFilters 里摘掉，再删服务与驱动文件，
        # 否则驱动文件被内核占着删不掉，重启后还会按 start=boot 再上栈。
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
                Write-Host "  已从类 UpperFilters 移除 SbgDiskFilter（$clsId）" -ForegroundColor Green
            }
        }
        sc.exe stop SbgDiskFilter 2>$null | Out-Null
        sc.exe delete SbgDiskFilter 2>$null | Out-Null
        Remove-Item -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\SbgDiskFilter' -Recurse -Force -ErrorAction SilentlyContinue
        $dSys = Join-Path $env:SystemRoot 'System32\drivers\SbgDiskFilter.sys'
        Remove-Item -LiteralPath $dSys -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $dSys) {
            Write-Host "  磁盘层驱动仍被占用：$dSys（重启后再删）" -ForegroundColor Yellow
        }
    }
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $dest -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $dest) {
        Write-Host "  安装目录未删干净：$dest（有进程占用，关掉面板/托盘后重试）" -ForegroundColor Yellow
    }
    Write-Host '已卸载（驱动删除后需重启才彻底生效）' -ForegroundColor Green
    return
}

#------------------------------ 升级前停机 ---------------------------------
# 覆盖安装（升级）时，旧的服务/面板还在跑，exe 被占用拷不进去；
# 更麻烦的是驱动还在密封状态，连自己的 System32\drivers\SbgFilter.sys 都会被自己拦成“介质受写保护”。
# 所以先停服务、结束面板、把 minifilter 卸出过滤链，解开封印再拷文件。
Write-Host '== 停止正在运行的服务与驱动 ==' -ForegroundColor Cyan
sc.exe stop SbgBaselineGuard 2>$null | Out-Null
for ($i = 0; $i -lt 20; $i++) {
    if (-not ((sc.exe query SbgBaselineGuard 2>$null) -match 'RUNNING')) { break }
    Start-Sleep -Milliseconds 500
}
Get-Process SbgPanel, SbgCli, SbgTray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500
if (-not $SkipDriver) {
    fltmc.exe unload SbgFilter 2>$null | Out-Null
    sc.exe stop SbgFilter 2>$null | Out-Null
    for ($i = 0; $i -lt 20; $i++) {
        if (-not (fltmc.exe filters 2>$null | Select-String 'SbgFilter')) { break }
        Start-Sleep -Milliseconds 500
    }
    if (fltmc.exe filters 2>$null | Select-String 'SbgFilter') {
        Write-Host '  驱动没能卸载（可能还有句柄）：覆盖可能失败，失败就重启后再装' -ForegroundColor Yellow
    } else {
        Write-Host '  驱动已卸载，只读封印已解除' -ForegroundColor Green
    }
}

#------------------------------ 测试签名 ----------------------------------
# v2.51（I08）：原来写的是
#     $ts = (bcdedit /enum '{current}' | Select-String 'testsigning').ToString()
# 问题在于：testsigning 关闭时，bcdedit 的输出里**根本没有这一行**，Select-String 返回空，
# 空对象上 .ToString() 在 $ErrorActionPreference='Stop' 下直接抛异常 →
# "本机没开测试签名"这种最常见的情况，反而是脚本第一步就死掉。
# 改成整段输出做正则匹配，匹配不到就是没开。
$tsOut = (bcdedit /enum '{current}' 2>$null | Out-String)
$tsOn  = $tsOut -match '(?im)^\s*testsigning\s+(Yes|是)'
if (-not $tsOn) {
    Write-Host '当前未开启 testsigning，驱动会因签名不受信任而拒绝加载。' -ForegroundColor Yellow
    if ($EnableTestSigning) {
        bcdedit /set testsigning on | Out-Null
        Write-Host '已开启 testsigning，需要重启后重新运行本脚本。' -ForegroundColor Yellow
        return
    }
    Write-Host '   如确认要继续（比如测试机本来就有别的签名方案），加 -SkipDriver。' -ForegroundColor Yellow
}

#------------------------------ 拷贝 --------------------------------------
Write-Host "== 部署到 $dest ==" -ForegroundColor Cyan
New-Item -ItemType Directory -Path $dest -Force | Out-Null
foreach ($f in 'SbgFilter.sys','SbgService.exe','SbgPanel.exe','SbgCli.exe','SbgTray.exe','SbgAct.exe','SbgPanel.exe.manifest','SbgFilter.inf','SbgMsg.dll') {
    $p = Join-Path $bin $f
    if (Test-Path $p) { Copy-Item $p $dest -Force }
}
# 配置模板：只在目标不存在时写入，避免升级时覆盖用户改过的名单
foreach ($f in 'whitelist.txt','hostlist.txt','trusted.txt','publishers.txt','servicing.txt') {
    $src = Join-Path $bin $f
    if (-not (Test-Path $src)) { $src = Join-Path $root "install\$f" }
    $dst = Join-Path $dest $f
    if ((Test-Path $src) -and -not (Test-Path $dst)) { Copy-Item $src $dst -Force }
}
# 首次安装写一份配置，默认就是密封只读
$cfg = Join-Path $dest 'sbgconfig.ini'
if (-not (Test-Path $cfg)) {
    $cfgText = @"
# 系统基线保护器配置：保存后服务会自动重新加载并下发
# mode: 0=正常 1=维护(全放行) 2=审计(只记录) 3=密封只读   timeout: 挂起超时秒数(5-3600)
# legacy: 0=只有系统维护宿主可写保护区(v2.9) 1=微软签名即放行(除 shell 借壳)，其他一律只读
# scope:  full=\Windows 与 \Program Files 整树（v2.14，需驱动 ABI>=2.14，否则自动退回窄口径）
#         narrow=只护下面 path= 列出的 9 条
# cache:  1=把临时文件与浏览器缓存重定向到 cacheroot   0=不重定向
scope=full
path=\Windows\System32
path=\Windows\SysWOW64
path=\Windows\System32\DriverStore
path=\Windows\WinSxS
path=\Program Files\Common Files\Microsoft Shared
path=\Program Files\WindowsApps
path=\Windows\SystemApps
path=\Program Files\Windows Defender
path=\ProgramData\Microsoft\Windows Defender
timeout=30
mode=3
legacy=1
cache=1
cacheroot=C:\SbgData
"@
    Set-Content -LiteralPath $cfg -Value $cfgText -Encoding UTF8
}

#------------------------------ 安装期模式窗口 ------------------------------
# v2.80a（D8，VM 实测 2026-12-27——重装时实测失败，这是真缺陷）
#   驱动 Start=1、服务 start=auto，两者一进入工作状态就按配置切到"密封只读"。
#   而本脚本后面还要写：
#       HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\...（注册事件日志源）
#       HKLM\SOFTWARE\Microsoft\Windows Defender                        （Defender 排除）
#       \Windows\Temp 等目录下建 junction                               （redirect.ps1）
#   这些全在驱动保护范围内（注册表保护表 kRegProtected 第 4 条就是 ...\Services），
#   而脚本自己是 powershell.exe —— 正好是驱动眼里的"借壳工具"（SbgShellProc），
#   一律按 STATUS_ACCESS_DENIED 拒掉。实测现象：
#       New-Item -Path HKLM:\...\EventLog\Application\SbgBaselineGuard
#       → UnauthorizedAccessException，$ErrorActionPreference='Stop' 直接打断脚本，
#         随后的开机兜底任务、整树封章任务、Defender 排除、缓存重定向、验收全部没跑。
#   为什么首装曾经"成功"：那时服务还没把可信表下发（gSealedReady=0），驱动整层放行，
#   属于时序侥幸；重装时服务起得快，就撞上了。
#   做法：安装期间把配置临时改成 audit(2)，让上述写入全部顺利完成；装完在脚本末尾
#   把 mode 恢复成原值（新装就是 3=密封只读）。
$cfgPrevMode = $null
function Set-InstallMode([int]$m) {
    $c = Join-Path $dest 'sbgconfig.ini'
    if (-not (Test-Path -LiteralPath $c)) { return }
    $hit = $false
    $lines = @(@(Get-Content -LiteralPath $c -Encoding UTF8) | ForEach-Object {
        if ($_ -match '^\s*mode\s*=') { $hit = $true; "mode=$m" } else { $_ }
    })
    if (-not $hit) { $lines += "mode=$m" }
    Set-Content -LiteralPath $c -Value $lines -Encoding UTF8
}
# v2.80a（D13，VM 实测 2026-12-27）：安装中途失败会让系统停在 audit（只记录、不拦），
# 等于防护静默失效，用户完全看不出来。两个措施：
#   1) 切 audit 前留一个 .installing 标记；下次安装看到它，就知道 ini 里的 2 是
#      "上次没装完留下的"，原值要按密封算，而不是把 2 当成用户的选择。
#   2) 加 trap：任何终止性错误先把 mode 恢复再退出，不留半截状态。
$instMark = Join-Path $dest '.installing'
if (Test-Path -LiteralPath $cfg) {
    foreach ($l in @(Get-Content -LiteralPath $cfg -Encoding UTF8)) {
        if ($l -match '^\s*mode\s*=\s*(\d+)') { $cfgPrevMode = [int]$Matches[1]; break }
    }
}
if ($null -eq $cfgPrevMode) { $cfgPrevMode = 3 }
# 安装目录里可能有一个 .installing 标记，两种来源、两种语义：
#   1) "installing"       —— 上次本脚本自己中途失败留下的（停在审计）
#   2) "orig=N"           —— 单文件安装器（Inno）在密封态升级前做的预解锁。
#                             它先把驱动切到审计才写得了这个文件，所以 N 是
#                             用户真正的原模式，必须原样恢复；否则会把安装器
#                             临时改出来的 2 当成用户的选择，装完变审计、防护静默失效。
if (Test-Path -LiteralPath $instMark) {
    $markTxt = ''
    try { $markTxt = ([string](Get-Content -LiteralPath $instMark -Raw -ErrorAction Stop)).Trim() } catch { }
    if ($markTxt -match '^orig=([0-3])$') {
        $cfgPrevMode = [int]$Matches[1]
        Write-Host ("  按安装器记录的原模式恢复（mode={0}）" -f $cfgPrevMode) -ForegroundColor DarkGray
    } elseif ($cfgPrevMode -eq 2) {
        Write-Host '  检测到上次安装未完成（停在审计模式），本次按密封恢复' -ForegroundColor Yellow
        $cfgPrevMode = 3
    }
}
$prevModeName = switch ($cfgPrevMode) { 0 {'normal'} 1 {'maint'} 2 {'audit'} default {'sealed'} }
trap {
    Write-Host ("  安装中断：{0}" -f $_.Exception.Message) -ForegroundColor Red
    Set-InstallMode $cfgPrevMode
    Write-Host ("  已把模式恢复为 {0}（mode={1}），请修正后重跑本脚本" -f $prevModeName, $cfgPrevMode) -ForegroundColor Yellow
    exit 1
}
Set-Content -LiteralPath $instMark -Value 'installing' -Encoding ASCII
Set-InstallMode 2
Write-Host "  安装期临时切到审计模式（原值 mode=$cfgPrevMode/$prevModeName，装完自动恢复）" -ForegroundColor DarkGray
Copy-Item (Join-Path $bin 'SbgFilter.sys') $drv -Force

# 公钥证书（自签测试用）也放到安装目录，方便以后重新导入
foreach ($c in @((Join-Path $bin 'SbgTest.cer'), (Join-Path $root 'install\SbgTest.cer'))) {
    if (Test-Path $c) { Copy-Item $c $dest -Force; break }
}

# 证书导入（让驱动签名可被本机信任）
# 不能用 Import-Certificate -CertStoreLocation Cert:\...：在 -NoProfile 的独立
# powershell.exe 会话里 Certificate provider 可能尚未加载，Cert: 这个 PSDrive
# 就不存在，会抛 "Cannot find drive. A drive with the name 'Cert' does not exist"
# 并让整个安装/卸载中断（v2.80a 单文件安装包实测踩到，驱动与服务因此没注册上）。
# certutil.exe 是系统原生工具，不依赖 PSDrive，作为主路径。
$cer = Join-Path $dest 'SbgTest.cer'
if (Test-Path $cer) {
    $certOk = $true
    $certutil = Join-Path $env:SystemRoot 'System32\certutil.exe'
    foreach ($store in @('Root', 'TrustedPublisher')) {
        & $certutil -addstore -f $store $cer 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { $certOk = $false }
    }
    if ($certOk) {
        Write-Host '  证书已导入 根 / 受信任的发布者'
    } else {
        # 回退：先把 Cert: 驱动器显式建出来，再走 PowerShell 原生 cmdlet
        try {
            if (-not (Test-Path -LiteralPath 'Cert:\')) {
                Import-Module Microsoft.PowerShell.Security -ErrorAction SilentlyContinue
                New-PSDrive -Name Cert -PSProvider Certificate -Root \ -Scope Global -ErrorAction SilentlyContinue | Out-Null
            }
            Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
            Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
            Write-Host '  证书已导入 根 / 受信任的发布者（PowerShell 回退路径）'
        } catch {
            Write-Warning "  证书导入失败：$($_.Exception.Message)"
        }
    }
}

$startMode = if ($DemandStart) { 'demand' } else { 'system' }

#------------------------------ 驱动服务 ----------------------------------
if (-not $SkipDriver) {
    Write-Host '== 注册 minifilter ==' -ForegroundColor Cyan
    sc.exe stop SbgFilter 2>$null | Out-Null
    sc.exe delete SbgFilter 2>$null | Out-Null
    Start-Sleep -Milliseconds 400

    sc.exe create SbgFilter type= filesys start= $startMode error= normal `
        binPath= "\SystemRoot\System32\drivers\SbgFilter.sys" `
        group= "FSFilter Activity Monitor" depend= FltMgr DisplayName= "System Baseline Guard Minifilter" | Out-Null
    # v2.82（G15）：注册/配置失败原来被 Out-Null 吞掉，安装脚本照样打印"完成"。
    if ($LASTEXITCODE -ne 0) {
        Write-Host ("  [警告] sc.exe create SbgFilter 返回 {0}（可能已存在，继续）" -f $LASTEXITCODE) -ForegroundColor Yellow
    }
    if (-not $DemandStart) {
        # 和后台服务一起开机自启：驱动在系统启动阶段加载，不等谁去拉
        sc.exe config SbgFilter start= system | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Host ("  [警告] sc.exe config SbgFilter start= system 返回 {0}" -f $LASTEXITCODE) -ForegroundColor Yellow }
    }

    $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\SbgFilter\Instances'
    New-Item -Path $key -Force | Out-Null
    New-ItemProperty -Path $key -Name 'DefaultInstance' -Value 'SbgDefaultInstance' -PropertyType String -Force | Out-Null
    New-Item -Path "$key\SbgDefaultInstance" -Force | Out-Null
    New-ItemProperty -Path "$key\SbgDefaultInstance" -Name 'Altitude' -Value '389980' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path "$key\SbgDefaultInstance" -Name 'Flags' -Value 0 -PropertyType DWord -Force | Out-Null

    $r = sc.exe start SbgFilter 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  驱动启动失败：$r" -ForegroundColor Red
        Write-Host '  常见原因：未开 testsigning / 签名未导入 / 上一次实例未清理（重启再来）' -ForegroundColor Yellow
    } else {
        Write-Host '  驱动已加载' -ForegroundColor Green
        fltmc.exe filters | Select-String 'SbgFilter'
    }

    # 启动键写死成 1（SERVICE_SYSTEM_START）：由系统加载器在启动阶段拉起，
    # 不等任何用户登录、不等 AutoStart 队列。minifilter 本来就该是 1。
    # v2.51（E78）：原来这一行无条件执行，把上面的 -DemandStart（按需加载）整个吃掉了 ——
    # 传了 -DemandStart 结果还是 Start=1，和 boot_breaker 里"降级成 demand"的文案对不上。
    if ($DemandStart) {
        sc.exe config SbgFilter start= demand | Out-Null
        Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\SbgFilter' -Name Start -Value 3 -Type DWord
        Write-Host '  SbgFilter 启动键 Start=3（按需加载，由服务自愈拉起）' -ForegroundColor Yellow
    } else {
        Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\SbgFilter' -Name Start -Value 1 -Type DWord
        Write-Host '  SbgFilter 启动键 Start=1（系统加载阶段，开机 7 秒内挂载）' -ForegroundColor Green
    }
}

#------------------------------ 后台服务 ----------------------------------
Write-Host '== 注册后台服务 ==' -ForegroundColor Cyan
& (Join-Path $dest 'SbgService.exe') --install
if ($LASTEXITCODE -ne 0) { Write-Host ("  [警告] SbgService --install 返回 {0}" -f $LASTEXITCODE) -ForegroundColor Yellow }
sc.exe config SbgBaselineGuard depend= SbgFilter | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host ("  [警告] 设置服务依赖失败（返回 {0}），开机顺序可能不保证" -f $LASTEXITCODE) -ForegroundColor Yellow }
# 启动键用 2（SERVICE_AUTO_START，就是"自动"）。
# 早先为了抢在写入方之前而设成 1（SERVICE_SYSTEM_START）并塞进 Base 加载组，
# 但 Start=0/1 在文档里是给驱动的语义，Win32 服务靠不靠得住全看 SCM 心情；
# 而且缓存联接是安装时建好、一直留着的，开机不需要再抢，所以没必要冒这个风险。
# 驱动那层保持 Start=1（系统加载），防护从开机第 7 秒就在（实测数据）。
sc.exe config SbgBaselineGuard start= auto | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host ("  [警告] sc.exe config start= auto 返回 {0}" -f $LASTEXITCODE) -ForegroundColor Yellow }
sc.exe config SbgBaselineGuard group= "" | Out-Null
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\SbgBaselineGuard' -Name Start -Value 2 -Type DWord
Remove-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\SbgBaselineGuard' -Name Group -ErrorAction SilentlyContinue
$svcStart = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SbgBaselineGuard').Start
Write-Host "  已设为 Start=$svcStart（自动启动），依赖 SbgFilter" -ForegroundColor Green

# 崩溃自动拉起：服务是被 SCM 拉起的独立进程，面板关不关都不影响它；
# 万一它自己异常退出（不是正常停止），这里让 SCM 在 5 秒后重启，最多连续三次。
sc.exe failure SbgBaselineGuard reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null
sc.exe qfailure SbgBaselineGuard | Out-Null
Write-Host '  已配置崩溃自愈（5s / 15s / 60s 三次重启）'

#------------------------------ 托盘助手 ----------------------------------
# 服务在 Session 0，弹不出托盘；由“登录时运行（最高权限）”的计划任务拉起 SbgTray.exe，
# 这样托盘图标出现在用户通知区，且本身已是管理员权限，可以直接操作驱动。
Write-Host '== 注册托盘助手 ==' -ForegroundColor Cyan
$trayExe = Join-Path $dest 'SbgTray.exe'
if (Test-Path $trayExe) {
    # 别用 schtasks /tr ""$trayExe""：路径带空格会被拆成 Command=C:\Program、Arguments=Files\...，
    # 任务照样显示 Ready，实际一登录就 0x800700C1 失败，托盘永远不出现（v2.9 的坑）。
    # 计划任务 cmdlet 把 Execute 与参数分开存，带空格路径不会被拆。
    Remove-SbgTask 'SbgTray'
    Import-Module ScheduledTasks -ErrorAction SilentlyContinue
    $trayUser = "$env:USERDOMAIN\$env:USERNAME"
    $trayAction = New-ScheduledTaskAction -Execute $trayExe -WorkingDirectory $dest
    $trayTrigger = New-ScheduledTaskTrigger -AtLogOn -User $trayUser
    $trayPrincipal = New-ScheduledTaskPrincipal -UserId $trayUser -LogonType Interactive -RunLevel Highest
    $traySettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName 'SbgTray' -Action $trayAction -Trigger $trayTrigger -Principal $trayPrincipal -Settings $traySettings -Force | Out-Null
    $trayCheck = (Get-ScheduledTask -TaskName 'SbgTray').Actions[0].Execute
    if ($trayCheck -eq $trayExe) {
        Write-Host "  托盘已注册（登录自启）: $trayCheck" -ForegroundColor Green
    } else {
        Write-Host "  托盘任务注册异常，实际命令: $trayCheck" -ForegroundColor Yellow
    }
    Start-Process -FilePath $trayExe -ErrorAction SilentlyContinue
} else {
    Write-Host '  未找到 SbgTray.exe，跳过托盘注册' -ForegroundColor Yellow
}

#------------------------------ 事件日志源 ---------------------------------
# 服务启动后会往"应用程序"日志写一条 ID 1001：告知 Windows 本机系统目录已只读保护。
# 事件源必须先注册，否则事件查看器里只显示"来源未知"。
Write-Host '== 注册事件日志源 ==' -ForegroundColor Cyan
$src = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\SbgBaselineGuard'
New-Item -Path $src -Force | Out-Null
$msgDll = Join-Path $dest 'SbgMsg.dll'
if (-not (Test-Path $msgDll)) { $msgDll = Join-Path $dest 'SbgService.exe' }
Set-ItemProperty -Path $src -Name EventMessageFile -Value $msgDll -Type ExpandString
Set-ItemProperty -Path $src -Name TypesSupported -Value 7 -Type DWord
Write-Host '  事件源 SbgBaselineGuard 已注册（应用程序日志）' -ForegroundColor Green

#------------------------------ 开机兜底 ----------------------------------
# Start=1 是文档里"只对驱动有效"的取值，Win32 服务写 1 有可能被 SCM 忽略。
# 真被忽略的话驱动还在、服务不在，审批/超时/缓存接管就全哑了。
# 这里再挂一个开机任务：开机 1 分钟后 sc start 一次（已在跑就什么也不做，退出码强制 0）。
Write-Host '== 注册开机兜底任务 ==' -ForegroundColor Cyan
Remove-SbgTask 'SbgBootGuard'
Import-Module ScheduledTasks -ErrorAction SilentlyContinue
$bootAction = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\cmd.exe') `
                                      -Argument '/c sc start SbgBaselineGuard >nul 2>&1 & exit 0'
$bootTrigger = New-ScheduledTaskTrigger -AtStartup
try { $bootTrigger.Delay = 'PT1M' } catch { }
$bootPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$bootSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                     -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName 'SbgBootGuard' -Action $bootAction -Trigger $bootTrigger `
                       -Principal $bootPrincipal -Settings $bootSettings -Force | Out-Null
Write-Host '  已注册 SbgBootGuard（开机 +1 分钟兜底拉起服务）' -ForegroundColor Green

#------------------------------ 整树封章任务 ----------------------------------
# 两层：
#   开机 +1 分钟 SbgTreeQuick —— 只比对"存档根值 vs 注册表副本"，毫秒级，
#     对标 macOS 引导程序校验 seal 本身，不重算整卷；
#   每月 1 日 03:20 SbgTreeFull —— 全量重算整树（实测 21GB / 约 5 分钟，
#     慢盘上可能几十分钟），用来发现"离线改文件"这类事后再算出来的篡改。
Write-Host '== 注册整树封章任务 ==' -ForegroundColor Cyan
Remove-SbgTask 'SbgTreeQuick'
Remove-SbgTask 'SbgTreeFull'
$cliExe = Join-Path $dest 'SbgCli.exe'
if (Test-Path $cliExe) {
    $qAction = New-ScheduledTaskAction -Execute $cliExe -Argument 'seal tree quick'
    $qTrigger = New-ScheduledTaskTrigger -AtStartup
    try { $qTrigger.Delay = 'PT1M' } catch { }
    $sysPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $qSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                    -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::FromMinutes(2)) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName 'SbgTreeQuick' -Action $qAction -Trigger $qTrigger `
                           -Principal $sysPrincipal -Settings $qSettings -Force | Out-Null
    Write-Host '  已注册 SbgTreeQuick（开机 +1 分钟，毫秒级根值比对）' -ForegroundColor Green

    $fAction = New-ScheduledTaskAction -Execute $cliExe -Argument 'seal tree verify'
    $fTrigger = New-ScheduledTaskTrigger -Daily -At '03:20'
    # 每月只跑一次全量：把日触发换成月触发更省事，但 New-ScheduledTaskTrigger 没有月粒度，
    # 这里用"每天触发 + 任务里不看日期"会每月跑 30 次，代价太大——所以改用 schtasks 建月任务。
    $fSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                    -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::FromHours(3)) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName 'SbgTreeFull' -Action $fAction -Trigger $fTrigger `
                           -Principal $sysPrincipal -Settings $fSettings -Force | Out-Null
    # 改成真正的"每月 1 日"：命令行 schtasks 的 /SC MONTHLY 是唯一稳的入口。
    # v2.80a（D12，VM 实测 2026-12-27）：原来是裸调 schtasks 传
    #     /TR ('"' + $cliExe + '" seal tree verify')
    # PowerShell 5.1 会把这个字符串再套一层引号交给 CreateProcess，schtasks 收到的是
    #     "C:\Program" Files\SbgBaselineGuard\SbgCli.exe seal tree verify
    # 于是报 ERROR: Invalid argument/option - 'Files\...' ；又因为
    # $ErrorActionPreference='Stop' + stderr 被转成 NativeCommandError，整个安装脚本
    # 就在这里断了（后面的 Defender 排除、缓存重定向、模式恢复全没跑，系统停在 audit）。
    # 坑就在于"带空格路径 + 内层引号"经 PS 转发会变形 —— 本文件第 270 行给托盘任务
    # 写注释时就点过这个坑，月任务这里漏改。
    # 现在统一交给 cmd.exe /c 转发（引号由 cmd 解析，和 uninstall.ps1 删任务同一写法），
    # 并且把 stderr 一并吞掉，不让它升级成终止错误。
    & "$env:SystemRoot\System32\cmd.exe" /c "schtasks /Create /TN SbgTreeFull /TR `"\`"$cliExe\`" seal tree verify`" /SC MONTHLY /D 1 /ST 03:20 /RU SYSTEM /RL HIGHEST /F >nul 2>&1" | Out-Null
    # v2.51（E79）：这条 schtasks 失败时上面注册的"每天 03:20"任务还在，全量校验会
    # 从每月一次变成每天一次（3 小时预算的全树扫描），必须报出来让人知道。
    $tfCheck = Get-ScheduledTask -TaskName 'SbgTreeFull' -ErrorAction SilentlyContinue
    $tfIsMonthly = $false
    if ($tfCheck) {
        foreach ($t in @($tfCheck.Triggers)) {
            if ($t.CimClass.CimClassName -match 'MSFT_TaskMonthlyTrigger') { $tfIsMonthly = $true }
        }
        if (-not $tfIsMonthly -and $tfCheck.Actions[0].Execute -eq $cliExe) {
            Write-Host '  月任务改写失败：SbgTreeFull 仍会按“每天 03:20 全量校验”运行（开销大），请手动检查' -ForegroundColor Yellow
        } else {
            Write-Host '  已注册 SbgTreeFull（每月 1 日 03:20 全量重算整树）' -ForegroundColor Green
        }
    } else {
        Write-Host '  SbgTreeFull 未注册成功，请手动检查' -ForegroundColor Yellow
    }
} else {
    Write-Host '  未找到 SbgCli.exe，跳过整树封章任务' -ForegroundColor Yellow
}

#------------------------------ Defender 进程排除 -----------------------------
# 整树哈希要逐个打开十万级文件。若每个文件都被 Defender 实时防护再扫一遍，
# 实测吞吐从约 65MB/s 掉到 5MB/s 以下（同一份代码、同一台机器，20 倍差距）。
# 只排除我们自己的两个可执行体（进程级），不排除任何系统路径，
# 对其它程序的实时防护完全不变。
try {
    Add-MpPreference -ExclusionProcess (Join-Path $dest 'SbgCli.exe') -ErrorAction Stop
    Add-MpPreference -ExclusionProcess (Join-Path $dest 'SbgService.exe') -ErrorAction SilentlyContinue
    Write-Host '  已把 SbgCli / SbgService 加入 Defender 进程排除（只为整树哈希提速）' -ForegroundColor Green
} catch {
    Write-Host '  Defender 排除未生效（系统可能没有该组件），影响仅是整树哈希会慢很多' -ForegroundColor Yellow
}
Write-Host ''
#------------------------------ 缓存/日志目录搬家 ------------------------------
# 系统区要"静态"，可 Windows 运行时有一批目录必须能写（预读、日志、转储、更新下载）。
# 把这些目录做成 junction 指到 C:\SbgData，系统区就真的不动了。
$redir = Join-Path $PSScriptRoot 'redirect.ps1'
if (Test-Path -LiteralPath $redir) {
    Write-Host '把"必须可写"的目录搬到 C:\SbgData（被占用的会自动跳过）：' -ForegroundColor Cyan
    # v2.51（I16）：用绝对路径调 Windows PowerShell。本脚本可能被 pwsh 7 拉起，
    # 而 'powershell' 这个名字在某些精简 PATH 里解析不到。
    $ps1 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $ps1)) { $ps1 = 'powershell.exe' }
    & $ps1 -NoProfile -ExecutionPolicy Bypass -File $redir
    Write-Host ''
}

#------------------------------ 磁盘层写保护（v2.0，默认随装） ------------------------------
# 文件层 minifilter 一个回调都收不到 \\.\PhysicalDrive0 的裸写 —— 彩虹猫（MEMZ）覆盖 0 号扇区
# 走的就是这条路。所以这里默认把 SbgDiskFilter 注册成 boot 启动的磁盘类上层过滤驱动：
#   · 挂到 DiskDrive {4D36E967-...} 与 Volume {71A27CDD-...} 两个设备安装类的 UpperFilters
#   · Start=0（SERVICE_BOOT_START）：class 上层过滤由磁盘类驱动在启动早期逐个 Attach，
#     Start=1 的加载时机晚于这个窗口，表现为开机卡 logo、无蓝屏、无日志（2027-01-01 实测两次）
#   · 只拦"带 FILE_OBJECT 的用户态裸写"，文件系统自己翻译的块写一律放行（VM 实测 331 次零误伤）
# 默认 Policy=1（拦截）而不是 2（审计）：V2.0 对外承诺"防彩虹猫"，默认审计等于没防。
# 想先观察一轮：安装时加 -DiskPolicy 2，或装完执行 SbgDiskCtl.exe audit。
# 不想要这一层：加 -SkipDisk。
if (-not $SkipDisk) {
    $diskSys = Join-Path $bin 'SbgDiskFilter.sys'
    if (-not (Test-Path -LiteralPath $diskSys)) {
        Write-Host '  [跳过] 包内没有 SbgDiskFilter.sys，磁盘层未安装' -ForegroundColor Yellow
    } else {
        Write-Host '== 注册磁盘层写保护（防彩虹猫 / bootkit） ==' -ForegroundColor Cyan
        $dSysDst = Join-Path $env:SystemRoot 'System32\drivers\SbgDiskFilter.sys'
        Copy-Item -LiteralPath $diskSys -Destination $dSysDst -Force
        Write-Host "  驱动 -> $dSysDst" -ForegroundColor Green
        $dCtl = Join-Path $bin 'SbgDiskCtl.exe'
        if (Test-Path -LiteralPath $dCtl) { Copy-Item -LiteralPath $dCtl -Destination (Join-Path $dest 'SbgDiskCtl.exe') -Force }

        # 升级时要先摘干净旧服务，再按 boot 启动重建
        sc.exe stop SbgDiskFilter 2>$null | Out-Null
        sc.exe delete SbgDiskFilter 2>$null | Out-Null
        Start-Sleep -Milliseconds 300
        sc.exe create SbgDiskFilter type= kernel start= boot error= normal `
            binPath= "\SystemRoot\System32\drivers\SbgDiskFilter.sys" `
            DisplayName= "SbgBaselineGuard 磁盘层写保护" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            # 已存在 → 改成覆盖配置，别把安装打断
            Write-Host ("  [提示] sc create 返回 {0}（服务已存在），改为更新配置" -f $LASTEXITCODE) -ForegroundColor Yellow
            sc.exe config SbgDiskFilter start= boot binPath= "\SystemRoot\System32\drivers\SbgDiskFilter.sys" 2>$null | Out-Null
        }
        $dKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\SbgDiskFilter'
        New-Item -Path $dKey -Force | Out-Null
        Set-ItemProperty -Path $dKey -Name Start -Value 0 -Type DWord
        Set-ItemProperty -Path $dKey -Name Type  -Value 1 -Type DWord
        Write-Host '  服务 SbgDiskFilter 已注册（Start=0 boot 启动）' -ForegroundColor Green

        foreach ($cls in @(
            @{ Id = '{4D36E967-E325-11CE-BFC1-08002BE10318}'; Name = 'DiskDrive' },
            @{ Id = '{71A27CDD-812A-11D0-BEC7-08002BE2092F}'; Name = 'Volume' })) {
            $cp = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$($cls.Id)"
            if (-not (Test-Path $cp)) { continue }
            $cur = @()
            $v = (Get-ItemProperty -Path $cp -Name UpperFilters -ErrorAction SilentlyContinue).UpperFilters
            if ($v) { $cur = @($v) }
            if ($cur -notcontains 'SbgDiskFilter') {
                # 追加到末尾 = 挂在最上层，别的过滤驱动仍在下面
                Set-ItemProperty -Path $cp -Name UpperFilters -Value (@($cur) + @('SbgDiskFilter')) -Type MultiString
                Write-Host ("  {0} UpperFilters += SbgDiskFilter（重启后上栈）" -f $cls.Name) -ForegroundColor Green
            } else {
                Write-Host ("  {0} UpperFilters 已包含 SbgDiskFilter" -f $cls.Name) -ForegroundColor Green
            }
        }

        New-Item -Path "$dKey\Parameters" -Force | Out-Null
        New-ItemProperty -Path "$dKey\Parameters" -Name 'Policy' -PropertyType DWord -Value $DiskPolicy -Force | Out-Null
        New-ItemProperty -Path "$dKey\Parameters" -Name 'VolumeWrite' -PropertyType DWord -Value $DiskVolumeWrite -Force | Out-Null
        $pl = if ($DiskPolicy -eq 1) { '拦截' } elseif ($DiskPolicy -eq 2) { '审计（只记不拦）' } else { '关闭' }
        Write-Host ("  策略 Policy={0}（{1}），裸卷写 VolumeWrite={2}" -f $DiskPolicy, $pl, $DiskVolumeWrite) -ForegroundColor Green
        Write-Host '  重启后生效；被拦的应用可用 SbgDiskCtl.exe allow <镜像名> 放行' -ForegroundColor DarkGray
    }
    Write-Host ''
}

#------------------------------ 基线与封章（v2.0） ------------------------------
# 以前：封章完全靠服务开机时"没有封章就建一次"。可当 baseline.dat 也一起丢了
# （安装包本身不带这个运行时文件），那条自愈分支根本走不到，装完就是
# "有驱动、没基线、没封章"的半残状态：面板一点校验就报错，日志每次开机刷"没有可用基线"。
# 现在：安装窗口内安装目录是可写的，直接在这里把基线和封章建好；开机只做校验。
$cliSeal = Join-Path $dest 'SbgCli.exe'
if (Test-Path -LiteralPath $cliSeal) {
    Write-Host '建立系统基线与封章：' -ForegroundColor Cyan
    & $cliSeal baseline save | Out-Host
    & $cliSeal seal build | Out-Host
}
Write-Host ''

#------------------------------ 恢复模式 ------------------------------
# 安装期为了绕过"被自己的驱动拦"临时切了审计模式，这里必须恢复。
# 顺序有讲究：一定要放在 redirect.ps1 之后 —— 回密封态后再去 \Windows 下建联接就建不动了。
#
# v2.80b（VM 实测 2026-12-27）：必须"先清 .installing 标记，再恢复密封"。
# 反过来做必然删不掉 —— 密封态下连删自己安装目录里的文件都会被驱动拒绝
# （错误 19 / 介质受写入保护），而删除带 -ErrorAction SilentlyContinue，
# 标记于是永久残留，下次安装就会误判"上次没装完（停在审计模式）"，
# 把用户自己选的审计模式强行改回密封。能执行到这里就算安装成功（失败已进 trap）。
Remove-Item -LiteralPath $instMark -Force -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $instMark) {
    Write-Host '  [警告] .installing 标记未能清除，下次安装可能误判"上次未完成"' -ForegroundColor Yellow
}

Set-InstallMode $cfgPrevMode
$cliRecover = Join-Path $dest 'SbgCli.exe'
$modeOk = $false
if (Test-Path -LiteralPath $cliRecover) {
    & $cliRecover mode $prevModeName | Out-Null
    Start-Sleep -Milliseconds 700
    $nowMode = (& $cliRecover mode 2>&1 | Out-String)
    if ($nowMode -match ('当前模式：\s*' + $cfgPrevMode)) { $modeOk = $true }
    if ($modeOk) {
        Write-Host ("  模式已恢复为 {0}（mode={1}）" -f $prevModeName, $cfgPrevMode) -ForegroundColor Green
    } else {
        Write-Host ("  [警告] 模式回读不一致，期望 {0}，实际：{1}" -f $prevModeName, $nowMode.Trim()) -ForegroundColor Yellow
        Write-Host "         可手工执行：& '$cliRecover' mode $prevModeName" -ForegroundColor Yellow
    }
} else {
    Write-Host ("  未找到 SbgCli.exe，模式已写入配置（{0}），服务 1 秒内自行加载" -f $prevModeName) -ForegroundColor Yellow
}

Write-Host '完成。启动面板：' -ForegroundColor Green
Write-Host "  & '$dest\SbgPanel.exe'"
Write-Host '白名单文件：' -ForegroundColor Cyan
Write-Host "  $dest\whitelist.txt   （每行一个镜像名，命中的进程写入自动放行）"




