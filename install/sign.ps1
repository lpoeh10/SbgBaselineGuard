#===========================================================================
#  sign.ps1  -  系统基线保护器 · 测试签名
#---------------------------------------------------------------------------
#  用自签代码签名证书给 SbgFilter.sys / SbgService.exe / SbgPanel.exe 签名。
#  测试机（VM）必须先把证书导入「受信任的根证书颁发机构」和「受信任的发布者」，
#  并开启 testsigning，驱动才能加载。
#
#  用法： powershell -ExecutionPolicy Bypass -File install\sign.ps1
#===========================================================================
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $root
$bin  = Join-Path $root 'bin'

$signtool = $null
$kitsBin = 'C:\Program Files (x86)\Windows Kits\10\bin'
# v2.51（E62）：$ErrorActionPreference='Stop' 下，路径不存在会让 Get-ChildItem 直接抛
# "找不到路径"的原始错误，把后面那句友好的"signtool.exe 未找到"顶掉。
# 换成先判存在、再静默枚举。
if (Test-Path -LiteralPath $kitsBin) {
    $signtool = Get-ChildItem -LiteralPath $kitsBin -Directory -ErrorAction SilentlyContinue |
                Sort-Object Name -Descending |
                ForEach-Object { Join-Path $_.FullName 'x64\signtool.exe' } |
                Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}
if (-not $signtool) { throw 'signtool.exe 未找到（需要 Windows SDK 的 bin\<ver>\x64\signtool.exe）' }

# 1) 找证书：优先复用旧项目的测试证书
$subject = 'CN=Doubao Security Tools (Test)'
$cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -like "$subject*" } | Select-Object -First 1
if (-not $cert) {
    $subject = 'CN=Sbg Baseline Guard (Test)'
    $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -like "$subject*" } | Select-Object -First 1
}
if (-not $cert) {
    Write-Host "  新建自签代码签名证书：$subject" -ForegroundColor Yellow
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject `
                -CertStoreLocation 'Cert:\CurrentUser\My' -HashAlgorithm SHA256 `
                -KeyAlgorithm RSA -KeyLength 2048 `
                -KeyUsage DigitalSignature -NotAfter (Get-Date).AddYears(5)
}
Write-Host "  证书：$($cert.Subject)  指纹 $($cert.Thumbprint)"

# 2) 导出公钥证书，供测试机导入
$cer = Join-Path $root 'install\SbgTest.cer'
Export-Certificate -Cert $cert -FilePath $cer -Type CERT | Out-Null
Write-Host "  已导出：$cer"

# 3) 签名
$targets = @()
foreach ($n in 'SbgFilter.sys','SbgDiskFilter.sys','SbgService.exe','SbgPanel.exe','SbgCli.exe','SbgDiskCtl.exe','SbgTray.exe','SbgAct.exe','SbgMsg.dll') {
    $p = Join-Path $bin $n
    if (Test-Path $p) { $targets += $p }
}
foreach ($t in $targets) {
    & $signtool sign /fd sha256 /sha1 $cert.Thumbprint /a $t | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "签名失败：$t" }
    $v = & $signtool verify /pa /q $t 2>&1
    Write-Host ("  [OK] {0,-18} {1}" -f (Split-Path $t -Leaf), $(if ($LASTEXITCODE -eq 0) { 'verify pass' } else { 'verify 需导入证书' }))
}
Write-Host ""
Write-Host "测试机导入证书（管理员 PowerShell）：" -ForegroundColor Cyan
Write-Host "  Import-Certificate -FilePath '$cer' -CertStoreLocation Cert:\LocalMachine\Root"
Write-Host "  Import-Certificate -FilePath '$cer' -CertStoreLocation Cert:\LocalMachine\TrustedPublisher"
Write-Host "  bcdedit /set testsigning on   # 重启生效"

