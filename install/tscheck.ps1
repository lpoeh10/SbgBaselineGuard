#===========================================================================
#  tscheck.ps1  -  读测试签名（testsigning）状态，供安装器 InitializeWizard 判断
#---------------------------------------------------------------------------
#  输出约定（installer 侧 GetTestSigning 只认这三个值）：
#    '1' = 测试签名已开
#    '0' = 测试签名未开
#    '?' = 读不到（典型：旧驱动处于密封态，把 bcdedit 的 BCD 读取拦掉了）
#
#  用法： powershell -ExecutionPolicy Bypass -File tscheck.ps1 -Out <文件>
#===========================================================================
param([string]$Out)

$state = '?'
try {
    $raw = & "$env:SystemRoot\System32\bcdedit.exe" /enum "{current}" 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0 -and $raw) {
        # 英文/中文系统都输出 "testsigning" 这个标识符，值可能是 Yes / No
        if ($raw -match '(?im)^\s*testsigning\s+(.+)$') {
            $v = $Matches[1].Trim().ToLower()
            if ($v -match '^(yes|on|是|开)') { $state = '1' }
            elseif ($v -match '^(no|off|否|关)') { $state = '0' }
            else { $state = '0' }
        }
        else {
            # 没有 testsigning 这一行 = 从未开启过
            $state = '0'
        }
    }
}
catch {
    $state = '?'
}

if ($Out) {
    try {
        Set-Content -LiteralPath $Out -Value $state -Encoding ASCII -NoNewline
    } catch { }
}
else {
    Write-Output $state
}
