# 把 Windows 运行时"必须可写"的目录搬到 C:\SbgData\redirects 下面。
# 依据：FBWF(Microsoft 的只读系统卷) 的 write-through 清单 + 本机实测的写入热点。
# 原则：只搬"内容属于状态、不属于程序"的目录；被占用的、跟注册表 hive / 事件日志 /
#      计划任务有关的一律不动（那些由驱动的豁免表放行），避免把系统弄坏。
#
# 用法:  powershell -ExecutionPolicy Bypass -File redirect.ps1 [-Undo]
param(
    [switch]$Undo
)

$ErrorActionPreference = 'Stop'
$root = 'C:\SbgData\redirects'

# 可安全搬走的目录（内容都是缓存/日志/转储）
# v2.66（E119）：Windows\Temp / Prefetch / WU-Download 三项从本表移除 ——
#   它们是 SbgService.exe 的 LinkSystemCaches() 每轮开机自己接管的（目标在 C:\SbgData\Sys\*）。
#   两边都蹲同一个源路径，谁后跑谁改指向：脚本把文件搬进 redirects\Windows_Temp，
#   服务再把联接改成 Sys\WindowsTemp，前一份数据就成了没人引用的孤儿。
#   现在一个源路径只有一个主人：运行期缓存归服务，其余归脚本。
#   旧装（本版本之前）已经由脚本接管的那三项，靠下面 $legacy 在 -Undo 里照原样还原。
$map = @(
    @{ Src = 'C:\Windows\SystemTemp';                   Name = 'Windows_SystemTemp' },
    @{ Src = 'C:\Windows\Minidump';                     Name = 'Windows_Minidump' },
    @{ Src = 'C:\Windows\LiveKernelReports';            Name = 'Windows_LiveKernelReports' },
    @{ Src = 'C:\Windows\Panther';                      Name = 'Windows_Panther' },
    @{ Src = 'C:\Windows\System32\config\systemprofile\AppData\Local\Temp'; Name = 'Config_SystemProfile_Temp' }
)

# 服务接管的三项：本脚本只负责“把旧装里由我们建的那些联接还原回去”，不再新建。
# v2.74l：Windows\Logs / System32\LogFiles / Windows\debug 三项从 $map 移到 $legacy ——
#   它们是 SbgService.exe 的 LinkSystemCaches() 每轮开机自己接管的（目标在 C:\SbgData\Sys\*）。
#   原因是实测这三条在机器上长期是普通目录（历史 -Undo 后没重建），而本脚本并不随客户端
#   装进安装目录，现场补不了；交给服务才有“开机自愈 + 有占用排队到重启”的能力。
$legacy = @(
    @{ Src = 'C:\Windows\Temp';                        Name = 'Windows_Temp' },
    @{ Src = 'C:\Windows\Prefetch';                    Name = 'Windows_Prefetch' },
    @{ Src = 'C:\Windows\SoftwareDistribution\Download'; Name = 'WU_Download' },
    @{ Src = 'C:\Windows\Logs';                        Name = 'Windows_Logs' },
    @{ Src = 'C:\Windows\System32\LogFiles';            Name = 'Windows_System32_LogFiles' },
    @{ Src = 'C:\Windows\debug';                        Name = 'Windows_debug' }
)

function Write-Out($s) { Write-Host $s }

if ($Undo) {
    # v2.50（审计第 10 条）：还原必须以"数据不丢"为第一原则。
    # 旧逻辑是 robocopy 拷回去、不管成功与否都 rmdir 掉链接 —— 拷贝失败时
    # 原路径直接消失，只剩 C:\SbgData\redirects 里那份。现在：
    #   · robocopy 退出码 < 8 才算成功（0 无变化 / 1 已复制 / 2 有额外项 / 3 1+2）；
    #   · 失败就保留链接，下次启动继续重试；
    #   · 结尾报告还有几项没还原。
    $undoFail = 0
    foreach ($m in @($map + $legacy)) {
        $i = Get-Item -LiteralPath $m.Src -Force -ErrorAction SilentlyContinue
        if ($i -and $i.LinkType) {
            # v2.51（E86）：旧顺序是"先 robocopy 回源路径、再 rmdir 链接"。
            # 可源路径此刻正是指向 $tgt 的 junction —— robocopy 等于把目录拷给它自己，
            # 比完全一致、退出码 0、判成功，随后 rmdir 掉链接：原路径变成一个空目录，
            # 真正的数据只剩在 C:\SbgData\redirects 里，"还原成功"其实是把链接删了。
            # 正确顺序：先摘链接（rmdir 只删链接、不删目标数据），再把数据拷回来；
            # 拷失败就把链接重新建上，保证数据仍然可达。
            $tgt = $i.Target | Select-Object -First 1
            cmd /c "rmdir `"$($m.Src)`"" | Out-Null
            $gone = -not (Test-Path -LiteralPath $m.Src)
            if (-not $gone) {
                Write-Out ("摘链接失败，跳过 {0}" -f $m.Src)
                $undoFail++
                continue
            }
            if ($tgt -and (Test-Path -LiteralPath $tgt)) {
                $null = robocopy $tgt $m.Src /E /R:0 /W:0 /NFL /NDL /NJH /NJS
                if ($LASTEXITCODE -ge 8) {
                    Write-Out ("拷回失败，重建链接保住数据 {0} -> {1}" -f $m.Src, $tgt)
                    cmd /c "mklink /J `"$($m.Src)`" `"$tgt`"" | Out-Null
                    $undoFail++
                    continue
                }
            } else {
                New-Item -ItemType Directory -Path $m.Src -Force | Out-Null
            }
            Write-Out ("还原 {0}" -f $m.Src)
        }
    }
    if ($undoFail -gt 0) { Write-Out ("有 {0} 项目录未还原，链接与数据都保留" -f $undoFail) }
    exit 0
}

if (-not (Test-Path -LiteralPath $root)) { New-Item -ItemType Directory -Path $root -Force | Out-Null }

$okCount = 0; $skipCount = 0; $failCount = 0
foreach ($m in $map) {
    $src = $m.Src
    $tgt = Join-Path $root $m.Name

    $item = Get-Item -LiteralPath $src -Force -ErrorAction SilentlyContinue
    if (-not $item) {
        # v2.80a（D14，VM 实测 2026-12-27）：原来这里会 New-Item 把目录建出来再重定向，
        # 结果 C:\Windows\SystemTemp 与 C:\Windows\Minidump 报
        #   "目录改名失败，跳过 ...：Cannot rename because item ... does not exist"
        # 原因是这两个目录在 Win10 上是"按需创建"的：建出来马上被系统收回，
        # Rename-Item 再去改名就找不到它了。更关键的是——目录本来就不存在，
        # 就没有任何需要搬走的内容，重定向本身毫无意义（蓝屏时才由内核建 Minidump，
        # 那时走的是内核 I/O，且这两个路径都已列入驱动豁免表）。
        # 正确做法：不存在就跳过，别去创建。
        Write-Out ("不存在，跳过 {0}（系统按需创建，无需接管）" -f $src)
        $skipCount++
        continue
    }
    if ($item.LinkType) {
        Write-Out ("已有链接 {0} -> {1}，跳过" -f $src, ($item.Target -join ','))
        $skipCount++
        continue
    }
    if (-not (Test-Path -LiteralPath $tgt)) { New-Item -ItemType Directory -Path $tgt -Force | Out-Null }

    # 目录里还有东西：先搬到目标目录。搬不干净就放弃，别硬来。
    $left = @(Get-ChildItem -LiteralPath $src -Force -ErrorAction SilentlyContinue)
    if ($left.Count -gt 0) {
        $null = robocopy $src $tgt /E /MOVE /R:0 /W:0 /NFL /NDL /NJH /NJS
        $left = @(Get-ChildItem -LiteralPath $src -Force -ErrorAction SilentlyContinue)
        if ($left.Count -gt 0) {
            Write-Out ("占用中，跳过 {0}（还剩 {1} 项搬不动，交给驱动豁免表）" -f $src, $left.Count)
            $skipCount++
            continue
        }
    }

    # v2.51（R07）：原来直接 Remove-Item -Recurse 把源目录删掉再建链接。
    # 删到一半遇到占用就抛异常 → 目录被删剩一个空壳、链接也没建成，系统里那个目录就"半残"了。
    # 改成"先改名（同卷 rename 是原子的）、再建链接、最后删改名后的空壳"：
    # 建链接失败就把名字改回来，任何时刻原路径都还在（要么是原目录，要么是链接）。
    $bak = "$src.sbg_old"
    if (Test-Path -LiteralPath $bak) {
        Remove-Item -LiteralPath $bak -Recurse -Force -ErrorAction SilentlyContinue
    }
    try {
        Rename-Item -LiteralPath $src -NewName (Split-Path -Leaf $bak) -ErrorAction Stop
    } catch {
        Write-Out ("目录改名失败，跳过 {0}：{1}" -f $src, $_.Exception.Message)
        $skipCount++
        continue
    }

    $linked = $false
    try {
        New-Item -ItemType Junction -Path $src -Target $tgt -ErrorAction Stop | Out-Null
        $linked = $true
    } catch {
        Write-Out ("建链接失败，恢复原名 {0}：{1}" -f $src, $_.Exception.Message)
        $failCount++
    }

    if ($linked) {
        # 源目录里的东西前面已经搬走了，剩下的一般是搬不动或期间新写入的：
        # 再搬一次，还搬不动就留着 sbg_old 不删（宁可留垃圾也不能丢数据）。
        $null = robocopy $bak $tgt /E /MOVE /R:0 /W:0 /NFL /NDL /NJH /NJS
        $still = @(Get-ChildItem -LiteralPath $bak -Recurse -Force -ErrorAction SilentlyContinue)
        if ($still.Count -eq 0) {
            Remove-Item -LiteralPath $bak -Recurse -Force -ErrorAction SilentlyContinue
        } else {
            Write-Out ("已重定向 {0}，但旧目录还有 {1} 项没搬走，保留 {2}" -f $src, $still.Count, $bak)
        }
        Write-Out ("已重定向 {0} -> {1}" -f $src, $tgt)
        $okCount++
    } else {
        Rename-Item -LiteralPath $bak -NewName (Split-Path -Leaf $src) -ErrorAction SilentlyContinue
    }
}

Write-Out ("汇总：成功 {0}，跳过 {1}，失败 {2}" -f $okCount, $skipCount, $failCount)
exit 0
