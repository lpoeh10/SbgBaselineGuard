#===========================================================================
#  check-toolchain.ps1  -  编译环境体检（VS / MSVC / SDK / WDK）
#---------------------------------------------------------------------------
#  用法： powershell -ExecutionPolicy Bypass -File build\check-toolchain.ps1
#  只读检查，不改任何东西；输出缺什么、从哪来、怎么修。
#===========================================================================
$ErrorActionPreference = 'Continue'

Write-Host "=== 1. 系统 ===" -ForegroundColor Cyan
$os = Get-CimInstance Win32_OperatingSystem
Write-Host ("  {0}  build {1}  {2}" -f $os.Caption, $os.BuildNumber, $os.OSArchitecture)

Write-Host "=== 2. Visual Studio / MSVC ===" -ForegroundColor Cyan
$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
$vsPath = $null
if (Test-Path $vswhere) {
    $vsPath = (& $vswhere -latest -prerelease -products * -property installationPath) -join ''
    $ver = (& $vswhere -latest -prerelease -products * -property installationVersion) -join ''
    Write-Host ("  VS: {0}  ({1})" -f $vsPath.Trim(), $ver.Trim())
} else {
    Write-Host "  [!] vswhere 不存在，Visual Studio 可能没装" -ForegroundColor Yellow
}
if ($vsPath) {
    $msvcDir = Join-Path $vsPath.Trim() 'VC\Tools\MSVC'
    if (Test-Path $msvcDir) {
        $msvc = (Get-ChildItem $msvcDir -Directory | Sort-Object Name -Descending | Select-Object -First 1).FullName
        $cl = Join-Path $msvc 'bin\Hostx64\x64\cl.exe'
        Write-Host ("  MSVC: {0}" -f $msvc)
        Write-Host ("  cl.exe: {0}" -f $(if (Test-Path $cl) { '有' } else { '缺失' }))
    } else { Write-Host "  [!] 没有 VC\Tools\MSVC，缺 C++ 生成工具" -ForegroundColor Yellow }
}

Write-Host "=== 3. Windows SDK ===" -ForegroundColor Cyan
$sdkRoot = 'C:\Program Files (x86)\Windows Kits\10'
$sdkVer = $null
if (Test-Path $sdkRoot) {
    $sdkVer = (Get-ChildItem (Join-Path $sdkRoot 'Include') -Directory -ErrorAction SilentlyContinue |
               Where-Object { $_.Name -match '^10\.' } |
               Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1).Name
    Write-Host ("  SDK 版本: {0}" -f $sdkVer)
    Write-Host ("  用户态头: {0}" -f $(if (Test-Path (Join-Path $sdkRoot "Include\$sdkVer\um\windows.h")) { '有' } else { '缺失' }))
} else { Write-Host "  [!] 没有 Windows Kits\10" -ForegroundColor Yellow }

Write-Host "=== 4. WDK（km 头/库）===" -ForegroundColor Cyan
$wdkVer = '10.0.26100.0'
$found = @()
foreach ($c in @('C:\DevTools\wdk', (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) '..\toolchain\wdk'))) {
    if (Test-Path (Join-Path $c "Include\$wdkVer\km\fltKernel.h")) { $found += $c }
}
Get-ChildItem 'C:\Users\Administrator\Desktop' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    $cand = Join-Path $_.FullName 'toolchain\wdk'
    if (Test-Path (Join-Path $cand "Include\$wdkVer\km\fltKernel.h")) { $found += $cand }
}
if (Test-Path (Join-Path $sdkRoot "Include\$wdkVer\km\fltKernel.h")) { $found += "$sdkRoot（官方安装）" }

if ($found.Count -eq 0) {
    Write-Host "  [!] 找不到 km 头：本机没有官方 WDK，也没有私存副本" -ForegroundColor Red
    Write-Host "      官方安装检查："
    Write-Host ("        WDKContentRoot 注册表: {0}" -f $(if ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' -ErrorAction SilentlyContinue).WDKContentRoot) { '有' } else { '无' }))
    $arp = Get-ChildItem 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction SilentlyContinue |
           ForEach-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).DisplayName } |
           Where-Object { $_ -match 'Driver Kit' }
    Write-Host ("        卸载项(Windows Driver Kit): {0}" -f $(if ($arp) { $arp -join '; ' } else { '无' }))
    Write-Host "      修法见 build\build_all.ps1 里的提示（NuGet 铺 C:\DevTools\wdk，或装 wdksetup）"
} else {
    foreach ($f in $found) { Write-Host ("  [OK] {0}" -f $f) -ForegroundColor Green }
    Write-Host ("  头文件数: {0}   库文件数: {1}" -f `
        (Get-ChildItem (Join-Path $found[0] "Include\$wdkVer\km") -File -ErrorAction SilentlyContinue | Measure-Object).Count, `
        (Get-ChildItem (Join-Path $found[0] "Lib\$wdkVer\km\x64") -File -ErrorAction SilentlyContinue | Measure-Object).Count)
}

Write-Host "=== 5. 测试签名 / 驱动加载前提 ===" -ForegroundColor Cyan
$bcd = (& "$env:SystemRoot\System32\bcdedit.exe" /enum '{current}' 2>$null) -join "`n"
Write-Host ("  testsigning: {0}" -f $(if ($bcd -match 'testsigning\s+Yes') { '已开' } else { '未开（装自签驱动前要开）' }))
Write-Host "=== 结论 ===" -ForegroundColor Cyan
if ($found.Count -gt 0 -and $sdkVer) { Write-Host "  驱动编译链可用" -ForegroundColor Green } else { Write-Host "  驱动编译链不完整，见上面 [!] 项" -ForegroundColor Red }
