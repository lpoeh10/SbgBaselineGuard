#===========================================================================
#  build_disk.ps1  -  磁盘层写保护（SbgDiskFilter）单独构建
#---------------------------------------------------------------------------
#  只编 SbgDiskFilter.sys 与 SbgDiskCtl.exe，不碰其它产物。
#  工具链与 build_all.ps1 完全一致：VS(MSVC) + SDK 26100 + WDK 26100 km 头。
#
#  用法： powershell -NoProfile -ExecutionPolicy Bypass -File build\build_disk.ps1
#         powershell -NoProfile -File build\build_disk.ps1 -W4      # 告警提到 /W4
#===========================================================================
param([switch]$W4)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $root
$src  = Join-Path $root 'src'
$bin  = Join-Path $root 'bin'
$obj  = Join-Path $root 'build\obj_disk'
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

# --- SDK -------------------------------------------------------------------
$sdkRoot = 'C:\Program Files (x86)\Windows Kits\10'
$sdkVer = (Get-ChildItem (Join-Path $sdkRoot 'Include') -Directory |
           Where-Object { $_.Name -match '^10\.' } |
           Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1).Name
Write-Host "  SDK   : $sdkVer"

# mt.exe / rc.exe 在 SDK bin 下，link 嵌清单时要用（缺了会报 LNK1158 无法运行 rc.exe）
$sdkBin = Join-Path $sdkRoot "bin\$sdkVer\x64"
if (Test-Path (Join-Path $sdkBin 'mt.exe')) { $env:PATH = "$sdkBin;$env:PATH" }
else { Write-Host "  [!] mt.exe 不在 $sdkBin，清单将无法嵌入" -ForegroundColor DarkYellow }

# --- WDK km 头与库 ---------------------------------------------------------
$wdkVer = '10.0.26100.0'
$wdkCandidates = @('C:\DevTools\wdk', (Join-Path $root 'toolchain\wdk'))
foreach ($desk in @([Environment]::GetFolderPath('Desktop'), 'C:\Users\Public\Desktop')) {
    if (-not $desk -or -not (Test-Path $desk)) { continue }
    Get-ChildItem -LiteralPath $desk -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $cand = Join-Path $_.FullName 'toolchain\wdk'
        if (Test-Path -LiteralPath (Join-Path $cand "Include\$wdkVer\km\ntddk.h")) { $wdkCandidates += $cand }
    }
}
$wdkInc = $null; $wdkLib = $null
foreach ($c in $wdkCandidates) {
    if (Test-Path -LiteralPath (Join-Path $c "Include\$wdkVer\km\ntddk.h")) {
        $wdkInc = Join-Path $c "Include\$wdkVer\km"
        $wdkLib = Join-Path $c "Lib\$wdkVer\km\x64"
        Write-Host "  WDK   : $c"
        break
    }
}
if (-not $wdkInc) { Fail '找不到 WDK km 头（应在 C:\DevTools\wdk）' }

$incKm = @("/I$wdkInc",
           "/I$sdkRoot\Include\$sdkVer\ucrt",
           "/I$sdkRoot\Include\$sdkVer\um",
           "/I$sdkRoot\Include\$sdkVer\shared",
           "/I$msvc\include")

$kmFlags = @('/nologo','/c','/kernel','/GS','/Gs-','/GR-','/W3','/O2','/Oi','/Gy',
             '/Zc:wchar_t-','/utf-8',
             '/D_AMD64_','/DAMD64','/D_WIN64','/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A00000C')
if ($W4) { $kmFlags = @($kmFlags | ForEach-Object { if ($_ -eq '/W3') { '/W4' } else { $_ } }) }

Write-Host ""
Write-Host "=== SbgDiskFilter.sys ===" -ForegroundColor Cyan
& $cl @kmFlags @incKm "/Fo$obj\" (Join-Path $src 'driver\SbgDisk.c')
if ($LASTEXITCODE -ne 0) { Fail 'SbgDiskFilter compile failed' }

& $link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /MACHINE:X64 `
        /INTEGRITYCHECK /NODEFAULTLIB /OPT:REF /OPT:ICF /INCREMENTAL:NO `
        "/MAP:$obj\SbgDiskFilter.map" "/OUT:$bin\SbgDiskFilter.sys" "$obj\SbgDisk.obj" `
        "/LIBPATH:$wdkLib" "/LIBPATH:$msvc\lib\x64" `
        "/LIBPATH:$sdkRoot\Lib\$sdkVer\km\x64" `
        ntoskrnl.lib BufferOverflowK.lib wdmsec.lib
if ($LASTEXITCODE -ne 0) { Fail 'SbgDiskFilter link failed' }
Write-Host ("  -> {0} ({1:N1} KB)" -f "$bin\SbgDiskFilter.sys", ((Get-Item "$bin\SbgDiskFilter.sys").Length/1KB)) -ForegroundColor Green

# --- 用户态 CLI ------------------------------------------------------------
$umFlags = @('/nologo','/c','/W3','/O2','/MT','/utf-8','/GS','/Gy',
             '/DUNICODE','/D_UNICODE','/D_WIN32_WINNT=0x0A00','/DWIN32_LEAN_AND_MEAN')
if ($W4) { $umFlags = @($umFlags | ForEach-Object { if ($_ -eq '/W3') { '/W4' } else { $_ } }) }
$incUm = @("/I$sdkRoot\Include\$sdkVer\um",
           "/I$sdkRoot\Include\$sdkVer\ucrt",
           "/I$sdkRoot\Include\$sdkVer\shared",
           "/I$msvc\include")

Write-Host ""
Write-Host "=== SbgDiskCtl.exe ===" -ForegroundColor Cyan
& $cl @umFlags @incUm "/Fo$obj\" (Join-Path $src 'tool\SbgDiskCtl.c')
if ($LASTEXITCODE -ne 0) { Fail 'SbgDiskCtl compile failed' }

& $link /nologo /SUBSYSTEM:CONSOLE /ENTRY:wmainCRTStartup /MACHINE:X64 `
        /OPT:REF /OPT:ICF /INCREMENTAL:NO "/MANIFEST:EMBED" `
        "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'" `
        "/OUT:$bin\SbgDiskCtl.exe" "$obj\SbgDiskCtl.obj" `
        "/LIBPATH:$sdkRoot\Lib\$sdkVer\um\x64" `
        "/LIBPATH:$sdkRoot\Lib\$sdkVer\ucrt\x64" `
        "/LIBPATH:$msvc\lib\x64" advapi32.lib
if ($LASTEXITCODE -ne 0) { Fail 'SbgDiskCtl link failed' }
Write-Host ("  -> {0} ({1:N1} KB)" -f "$bin\SbgDiskCtl.exe", ((Get-Item "$bin\SbgDiskCtl.exe").Length/1KB)) -ForegroundColor Green

Write-Host ""
Write-Host "产物：" -ForegroundColor Green
Get-ChildItem $bin -Filter 'SbgDisk*' -File | ForEach-Object { "  {0,-24} {1,9:N1} KB" -f $_.Name, ($_.Length/1KB) }
Write-Host ""
Write-Host "安装/卸载： powershell -NoProfile -ExecutionPolicy Bypass -File install\diskguard.ps1 [-Uninstall]"
