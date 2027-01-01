#===========================================================================
#  build_all.ps1  -  系统基线保护器 · 一键重建
#---------------------------------------------------------------------------
#  完全走 cl.exe + link.exe 直连，不依赖 MSBuild / WDK VSIX。
#  工具链：Visual Studio（MSVC 14.5x） + Windows SDK 26100 + WDK 26100 km 头
#
#  用法： powershell -ExecutionPolicy Bypass -File build\build_all.ps1
#        powershell -ExecutionPolicy Bypass -File build\build_all.ps1 -W4
#          -W4 只做"审计编译"：告警提到 /W4，仍会正常链接，用来捞 /W3 看不见的问题。
#          v2.51 的 E20（1 字节字段被按 LONG 原子操作）就是 C4133 级告警漏掉的后果，
#          所以留一个随时能跑的高告警档口子。
param(
    [switch]$W4,
    [switch]$Analyze
)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $root
$src  = Join-Path $root 'src'
$bin  = Join-Path $root 'bin'
$obj  = Join-Path $root 'build\obj'
New-Item -ItemType Directory -Path $bin, $obj -Force | Out-Null

function Fail($m) { Write-Host "  [!] $m" -ForegroundColor Red; exit 1 }

# --- VS / MSVC -------------------------------------------------------------
$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
$vsPath = $null
if (Test-Path $vswhere) { $vsPath = & $vswhere -latest -prerelease -products * -property installationPath }
if (-not $vsPath) {
    foreach ($c in 'C:\Program Files\Microsoft Visual Studio\18\Insiders',
                   'C:\Program Files\Microsoft Visual Studio\2026\Community',
                   'C:\Program Files\Microsoft Visual Studio\2022\Community') {
        if (Test-Path (Join-Path $c 'VC\Tools\MSVC')) { $vsPath = $c; break }
    }
}
if (-not $vsPath) { Fail 'no Visual Studio found' }
$vsPath = "$vsPath".Trim()

$msvc = (Get-ChildItem (Join-Path $vsPath 'VC\Tools\MSVC') -Directory |
         Sort-Object Name -Descending | Select-Object -First 1).FullName
$cl   = Join-Path $msvc 'bin\Hostx64\x64\cl.exe'
$link = Join-Path $msvc 'bin\Hostx64\x64\link.exe'
if (-not (Test-Path $cl)) { Fail "cl.exe missing: $cl" }
Write-Host "  VS    : $vsPath"
Write-Host "  MSVC  : $msvc"

# --- SDK ------------------------------------------------------------------
$sdkRoot = 'C:\Program Files (x86)\Windows Kits\10'
if (-not (Test-Path $sdkRoot)) { Fail 'Windows SDK 10 not found' }
$sdkVer = (Get-ChildItem (Join-Path $sdkRoot 'Include') -Directory |
           Where-Object { $_.Name -match '^10\.' } |
           Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1).Name
Write-Host "  SDK   : $sdkVer"

# mt.exe / rc.exe 在 SDK bin 下，link 嵌清单时要用
$sdkBin = Join-Path $sdkRoot "bin\$sdkVer\x64"
if (Test-Path (Join-Path $sdkBin 'mt.exe')) { $env:PATH = "$sdkBin;$env:PATH" }
else { Write-Host "  [!] mt.exe 不在 $sdkBin，清单将无法嵌入" -ForegroundColor DarkYellow }

# --- WDK km 头与库（优先机器级私存副本，其次本项目 toolchain，最后旧工程副本/系统） ---
# 说明：本机并没有装官方 WDK（Windows Kits 树下没有 km，也没有 ARP 项），
#       km 头只能来自私存副本。机器级副本固定放 C:\DevTools\wdk，避免每个新工程都要重铺。
$wdkVer = '10.0.26100.0'
$wdkCandidates = @('C:\DevTools\wdk', (Join-Path $root 'toolchain\wdk'))
# 复用桌面上其它工程已经备好的 WDK 副本（不写死中文目录名，避免 5.1 编码问题）
foreach ($desk in @([Environment]::GetFolderPath('Desktop'), 'C:\Users\Public\Desktop')) {
    if (-not $desk -or -not (Test-Path $desk)) { continue }
    Get-ChildItem -LiteralPath $desk -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $cand = Join-Path $_.FullName 'toolchain\wdk'
        if (Test-Path -LiteralPath (Join-Path $cand "Include\$wdkVer\km\fltKernel.h")) { $wdkCandidates += $cand }
    }
}
$wdkInc = $null; $wdkLib = $null
foreach ($c in $wdkCandidates) {
    if (Test-Path -LiteralPath (Join-Path $c "Include\$wdkVer\km\fltKernel.h")) {
        $wdkInc = Join-Path $c "Include\$wdkVer\km"
        $wdkLib = Join-Path $c "Lib\$wdkVer\km\x64"
        Write-Host "  WDK   来源: $c"
        break
    }
}
if (-not $wdkInc) {
    $wdkInc = Join-Path $sdkRoot "Include\$wdkVer\km"
    $wdkLib = Join-Path $sdkRoot "Lib\$wdkVer\km\x64"
    Write-Host "  WDK   来源: 系统 Windows Kits（若为 SDK 目录通常没有 km）" -ForegroundColor DarkYellow
}
if (-not (Test-Path -LiteralPath (Join-Path $wdkInc 'fltKernel.h'))) {
    Fail @"
fltKernel.h not found at $wdkInc
  本机没有安装官方 WDK，也没有可用的私存副本。两种修法：
  1) 快速：把 WDK NuGet（Microsoft.Windows.WDK.x64，版本与 SDK 同为 26100）解包后的
     c\Include\$wdkVer\km 与 c\Lib\$wdkVer\km\x64 铺到 C:\DevTools\wdk\Include\$wdkVer\km、
     C:\DevTools\wdk\Lib\$wdkVer\km\x64（可参考 C:\DevTools\wdk\VERSION.txt 的说明）。
  2) 正规：安装 WDK 26100（wdksetup.exe，需 VS 的 Windows Driver Kit 组件），
     装完 km 会落在 Windows Kits\10 下，本脚本也能直接用。
"@
}
Write-Host "  WDK   : $wdkInc"

$incKm = @("/I$wdkInc",
           "/I$sdkRoot\Include\$sdkVer\ucrt",
           "/I$sdkRoot\Include\$sdkVer\um",
           "/I$sdkRoot\Include\$sdkVer\shared",
           "/I$msvc\include")

# v2.50（审计第 11 条）：恢复 /GS（缓冲区安全检查）。
#   当初为了绕链接错误把 /GS 关掉了，那是"为了编译通过牺牲安全检查"。
#   现在按正确做法补回来：/GS 打开，并在链接行显式带上 BufferOverflowK.lib
#   （__security_check_cookie / __security_cookie 由它提供，WDK 自带）。
#   /Gs- 保留：内核栈固定，WDK 对驱动默认就是这个，不涉及安全检查关闭。
$kmFlags = @('/nologo','/c','/kernel','/GS','/Gs-','/GR-','/W3','/O2','/Oi','/Gy',
             '/Zc:wchar_t-','/utf-8','/DFLT_MANAGER',
             '/D_AMD64_','/DAMD64','/D_WIN64','/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A00000C')

function BuildDriver($name, $source, [string[]]$libs) {
    Write-Host ""
    Write-Host "=== $name.sys ===" -ForegroundColor Cyan
    & $cl @kmFlags @incKm "/Fo$obj\" $source
    if ($LASTEXITCODE -ne 0) { Fail "$name compile failed" }
    & $link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /MACHINE:X64 `
            /INTEGRITYCHECK /NODEFAULTLIB /OPT:REF /OPT:ICF /INCREMENTAL:NO `
            "/MAP:$obj\..\$name.map" "/OUT:$bin\$name.sys" "$obj\$name.obj" `
            "/LIBPATH:$wdkLib" "/LIBPATH:$msvc\lib\x64" `
            "/LIBPATH:$sdkRoot\Lib\$sdkVer\km\x64" @libs
    if ($LASTEXITCODE -ne 0) { Fail "$name link failed" }
    Write-Host ("  -> {0} ({1:N1} KB)" -f "$bin\$name.sys", ((Get-Item "$bin\$name.sys").Length/1KB)) -ForegroundColor Green
}

BuildDriver 'SbgFilter' (Join-Path $src 'driver\SbgFilter.c') @('ntoskrnl.lib','FltMgr.lib','Wdmsec.lib','BufferOverflowK.lib')

#--------------------------------------------------------------------------
#  用户态组件
#--------------------------------------------------------------------------
$umFlags = @('/nologo','/c','/W3','/O2','/MT','/utf-8','/GS','/Gy',
             '/DUNICODE','/D_UNICODE','/D_WIN32_WINNT=0x0A00','/DWIN32_LEAN_AND_MEAN')
$incUm = @("/I$sdkRoot\Include\$sdkVer\um",
           "/I$sdkRoot\Include\$sdkVer\ucrt",
           "/I$sdkRoot\Include\$sdkVer\shared",
           "/I$sdkRoot\Include\$sdkVer\cppwinrt",
           "/I$msvc\include")
if ($W4) {
    # 审计档：/W3 → /W4。只影响告警量，不改优化、不改链接参数。
    $kmFlags = @($kmFlags | ForEach-Object { if ($_ -eq '/W3') { '/W4' } else { $_ } })
    $umFlags = @($umFlags | ForEach-Object { if ($_ -eq '/W3') { '/W4' } else { $_ } })
    Write-Host '  [审计] 告警等级已提到 /W4' -ForegroundColor Yellow
}
if ($Analyze) {
    # /analyze：跑 MSVC 的静态分析器（空指针解引用、未初始化读、越界、句柄泄漏等）。
    # 只用于挖洞，不改任何编译产物语义；分析出的告警按 /WX- 处理，不阻断链接。
    $kmFlags += '/analyze'
    $umFlags += '/analyze'
    Write-Host '  [审计] 已开启 /analyze 静态分析' -ForegroundColor Yellow
}
$libUm = @("/LIBPATH:$sdkRoot\Lib\$sdkVer\um\x64",
           "/LIBPATH:$sdkRoot\Lib\$sdkVer\ucrt\x64",
           "/LIBPATH:$msvc\lib\x64")

#--------------------------------------------------------------------------
#  应用图标资源：build\res\sbg.rc（高清盾牌，由 build\make_ico.ps1 从
#  setup\sbg_hd.png 生成 setup\sbg.ico）→ rc.exe → obj\sbg.res → 链接进 exe
#--------------------------------------------------------------------------
$resArgs = @()
$rcSrc = Join-Path $root 'build\res\sbg.rc'
$rcExeEarly = Join-Path $sdkBin 'rc.exe'
if ((Test-Path -LiteralPath $rcSrc) -and (Test-Path -LiteralPath $rcExeEarly)) {
    Push-Location (Join-Path $root 'build\res')
    & $rcExeEarly /nologo /fo "$obj\sbg.res" 'sbg.rc' | Out-Null
    $rcIconExit = $LASTEXITCODE
    Pop-Location
    if ($rcIconExit -eq 0 -and (Test-Path -LiteralPath "$obj\sbg.res")) {
        $resArgs = @("$obj\sbg.res")
        Write-Host ("  图标资源: obj\sbg.res ({0:N1} KB)" -f ((Get-Item "$obj\sbg.res").Length/1KB))
    } else {
        Write-Host '  [!] rc.exe 编译图标失败，exe 用系统默认图标' -ForegroundColor DarkYellow
    }
}

function BuildExe($name, $source, [string[]]$libs, [switch]$Gui,
                  [string[]]$ExtraSources = @(), [string[]]$ExtraLibs = @(),
                  [switch]$NoAdmin, [switch]$Icon) {
    Write-Host ""
    Write-Host "=== $name.exe ===" -ForegroundColor Cyan
    # v2.68（E123）：允许一个 exe 由多个源文件组成（托盘 = 纯 C 主体 + C++/WinRT 通知层）。
    #   .cpp 单独给 /std:c++17 /EHsc（cppwinrt 头文件要求），.c 仍按 C 编，
    #   两边都是 /MT 静态 CRT，链接不会打架。
    $all = @($source) + $ExtraSources
    $objs = @()
    foreach ($s in $all) {
        $flags = $umFlags
        # C++/WinRT 在 C++17 下会去 include <experimental/coroutine>（MSVC 14.5x 已把它判为
        # 废弃并直接 static_assert 报错），所以这里按 C++20 编：协程走标准 <coroutine>。
        if ($s -match '\.cpp$') { $flags = @($umFlags) + @('/std:c++20','/EHsc','/permissive-') }
        & $cl @flags @incUm "/Fo$obj\" $s
        if ($LASTEXITCODE -ne 0) { Fail "$name compile failed ($s)" }
        $objs += (Join-Path $obj ((Split-Path $s -Leaf) -replace '\.(c|cpp)$','.obj'))
    }
    $sub = if ($Gui) { '/SUBSYSTEM:WINDOWS' } else { '/SUBSYSTEM:CONSOLE' }
    $entry = if ($Gui) { '/ENTRY:wWinMainCRTStartup' } else { '/ENTRY:wmainCRTStartup' }
    # -NoAdmin：GUI 子系统但清单用 asInvoker（SbgAct.exe 要能被协议激活直接拉起，不能弹 UAC）
    $uac = if ($Gui -and -not $NoAdmin) { "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'" }
                  else   { "/MANIFESTUAC:level='asInvoker' uiAccess='false'" }
    # 图标只塞进面板/托盘（-Icon），别的 exe 不需要，省掉 280 KB 一份的图标资源
    $linkRes = @()
    if ($Icon) { $linkRes = $resArgs }
    & $link /nologo $sub $entry /MACHINE:X64 /OPT:REF /OPT:ICF /INCREMENTAL:NO `
            "/MANIFEST:EMBED" $uac `
            "/OUT:$bin\$name.exe" @objs @libUm @libs @ExtraLibs @linkRes
    if ($LASTEXITCODE -ne 0) { Fail "$name link failed" }
    Write-Host ("  -> {0} ({1:N1} KB)" -f "$bin\$name.exe", ((Get-Item "$bin\$name.exe").Length/1KB)) -ForegroundColor Green
}

BuildExe 'SbgService' (Join-Path $src 'service\SbgService.c') @('advapi32.lib','shell32.lib','user32.lib')
BuildExe 'SbgPanel'   (Join-Path $src 'panel\SbgPanel.c')     @('comctl32.lib','advapi32.lib','shell32.lib','gdi32.lib','user32.lib') -Gui -Icon
BuildExe 'SbgCli'     (Join-Path $src 'tool\SbgCli.c')        @('advapi32.lib','user32.lib')
# v2.68（E123）：托盘 = 纯 C 主体 + C++/WinRT 系统通知层（toast 带按钮）
BuildExe 'SbgTray'    (Join-Path $src 'tray\SbgTray.c')       @('shell32.lib','advapi32.lib','user32.lib','ole32.lib','propsys.lib') `
                      -Gui -ExtraSources @((Join-Path $src 'tray\SbgToast.cpp')) -ExtraLibs @('windowsapp.lib') -Icon
# v2.68（E123）：系统通知按钮的协议激活转发器（asInvoker，点按钮不弹 UAC）
BuildExe 'SbgAct'     (Join-Path $src 'tray\SbgAct.c')        @('user32.lib','shell32.lib') -Gui -NoAdmin

Copy-Item (Join-Path $src '..\install\admin.manifest') (Join-Path $bin 'SbgPanel.exe.manifest') -Force -ErrorAction SilentlyContinue

#--------------------------------------------------------------------------
#  事件消息 DLL：让事件查看器能显示中文正文（而不是"找不到描述"）
#--------------------------------------------------------------------------
Write-Host ""
Write-Host "=== SbgMsg.dll ===" -ForegroundColor Cyan
$mcExe = Join-Path $sdkBin 'mc.exe'
$rcExe = Join-Path $sdkBin 'rc.exe'
$mcFile = Join-Path $src 'eventmsg\SbgMsg.mc'
if ((Test-Path $mcExe) -and (Test-Path $rcExe) -and (Test-Path $mcFile)) {
    # mc 的 -h / -r 是"目录"，-z 是 .bin 的基名；写成文件路径会被当成目录再拼一层
    & $mcExe -h $obj -r $obj -z SbgMsg $mcFile | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail 'mc.exe failed (SbgMsg.mc)' }
    Push-Location $obj
    & $rcExe /nologo /I "$sdkRoot\Include\$sdkVer\um" /I "$sdkRoot\Include\$sdkVer\shared" `
              /fo "$obj\SbgMsg.res" "$obj\SbgMsg.rc" | Out-Null
    $rcExit = $LASTEXITCODE
    Pop-Location
    if ($rcExit -ne 0) { Fail 'rc.exe failed (SbgMsg.rc)' }
    & $link /nologo /DLL /NOENTRY /MACHINE:X64 "/OUT:$bin\SbgMsg.dll" "$obj\SbgMsg.res"
    if ($LASTEXITCODE -ne 0) { Fail 'SbgMsg.dll link failed' }
    Write-Host ("  -> {0} ({1:N1} KB)" -f "$bin\SbgMsg.dll", ((Get-Item "$bin\SbgMsg.dll").Length/1KB)) -ForegroundColor Green
} else {
    Write-Host '  [!] mc.exe/rc.exe 或 SbgMsg.mc 缺失，跳过消息 DLL' -ForegroundColor DarkYellow
}

Write-Host ""
Write-Host "=== 产物 ===" -ForegroundColor Green
Get-ChildItem $bin -File | ForEach-Object { "{0,-24} {1,9:N1} KB" -f $_.Name, ($_.Length/1KB) }
Write-Host ""
Write-Host "签名： powershell -ExecutionPolicy Bypass -File install\sign.ps1"
