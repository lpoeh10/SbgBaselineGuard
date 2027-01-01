#===========================================================================
#  build_panel.ps1  -  只编控制面板 SbgPanel.exe（不动驱动/服务/CLI）
#  工具链同 build_all.ps1：cl.exe + link.exe 直连
#===========================================================================
param([switch]$W4)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $root
$src  = Join-Path $root 'src'
$bin  = Join-Path $root 'bin'
$obj  = Join-Path $root 'build\obj'
New-Item -ItemType Directory -Path $bin, $obj -Force | Out-Null

function Fail($m) { Write-Host "  [!] $m" -ForegroundColor Red; exit 1 }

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

$sdkRoot = 'C:\Program Files (x86)\Windows Kits\10'
if (-not (Test-Path $sdkRoot)) { Fail 'Windows SDK 10 not found' }
$sdkVer = (Get-ChildItem (Join-Path $sdkRoot 'Include') -Directory |
           Where-Object { $_.Name -match '^10\.' } |
           Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1).Name
$sdkBin = Join-Path $sdkRoot "bin\$sdkVer\x64"
if (Test-Path (Join-Path $sdkBin 'mt.exe')) { $env:PATH = "$sdkBin;$env:PATH" }

Write-Host "  MSVC  : $msvc"
Write-Host "  SDK   : $sdkVer"

$umFlags = @('/nologo','/c','/W3','/O2','/MT','/utf-8','/GS','/Gy',
             '/DUNICODE','/D_UNICODE','/D_WIN32_WINNT=0x0A00','/DWIN32_LEAN_AND_MEAN')
if ($W4) { $umFlags = @($umFlags | ForEach-Object { if ($_ -eq '/W3') { '/W4' } else { $_ } }) }
$incUm = @("/I$sdkRoot\Include\$sdkVer\um",
           "/I$sdkRoot\Include\$sdkVer\ucrt",
           "/I$sdkRoot\Include\$sdkVer\shared",
           "/I$sdkRoot\Include\$sdkVer\winrt",
           "/I$msvc\include")
$libUm = @("/LIBPATH:$sdkRoot\Lib\$sdkVer\um\x64",
           "/LIBPATH:$sdkRoot\Lib\$sdkVer\ucrt\x64",
           "/LIBPATH:$msvc\lib\x64")

$source = Join-Path $src 'panel\SbgPanel.c'
Write-Host "=== SbgPanel.exe ===" -ForegroundColor Cyan
& $cl @umFlags @incUm "/Fo$obj\" $source
if ($LASTEXITCODE -ne 0) { Fail 'SbgPanel compile failed' }

& $link /nologo /SUBSYSTEM:WINDOWS /ENTRY:wWinMainCRTStartup /MACHINE:X64 /OPT:REF /OPT:ICF /INCREMENTAL:NO `
        "/MANIFEST:EMBED" "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'" `
        "/OUT:$bin\SbgPanel.exe" "$obj\SbgPanel.obj" @libUm `
        comctl32.lib advapi32.lib shell32.lib gdi32.lib user32.lib dwmapi.lib
if ($LASTEXITCODE -ne 0) { Fail 'SbgPanel link failed' }
Write-Host ("  -> {0} ({1:N1} KB)" -f "$bin\SbgPanel.exe", ((Get-Item "$bin\SbgPanel.exe").Length/1KB)) -ForegroundColor Green
