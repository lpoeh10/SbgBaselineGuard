#===========================================================================
#  make_ico.ps1 - 把高清 PNG 盾牌图转成多尺寸 ICO（16/20/24/32/40/48/64/96 + 128/256 PNG）
#  用法： powershell -ExecutionPolicy Bypass -File build\make_ico.ps1
#  说明： <=96 的尺寸写 32bpp 位图条目（GDI 老路径最稳），128/256 写 PNG 条目（Vista+）
#===========================================================================
param(
    [string]$Png = (Join-Path $PSScriptRoot 'setup\sbg_hd.png'),
    [string]$Ico = (Join-Path $PSScriptRoot 'setup\sbg.ico')
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$src = [System.Drawing.Bitmap]::FromFile($Png)
# 36/45/54/72/90/108 是为 36dp 品牌标志在 100%/125%/150%/200% DPI 下准备的整数像素档，
# 面板按"实际像素尺寸"取图标，取得到就不用缩放，边缘才是原生清晰度。
$sizes = @(16, 20, 24, 32, 36, 40, 45, 48, 54, 64, 72, 90, 96, 108, 128, 256)

function Resize-To([System.Drawing.Bitmap]$b, [int]$n) {
    $out = New-Object System.Drawing.Bitmap($n, $n, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($out)
    $g.CompositingMode    = [System.Drawing.Drawing2D.CompositingMode]::SourceCopy
    $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $g.InterpolationMode  = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode    = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.SmoothingMode      = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)
    $g.DrawImage($b, (New-Object System.Drawing.Rectangle(0, 0, $n, $n)))
    $g.Dispose()
    return $out
}

function Get-PngBytes([System.Drawing.Bitmap]$b) {
    $ms = New-Object System.IO.MemoryStream
    $b.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bytes = $ms.ToArray()
    $ms.Dispose()
    return $bytes
}

# 32bpp DIB 条目：BITMAPINFOHEADER + BGRA 自下而上 + 1bpp AND 掩码
function Get-DibBytes([System.Drawing.Bitmap]$b, [int]$n) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $maskRow = [int]([Math]::Ceiling($n / 8.0))
    $maskStride = if (($maskRow % 4) -ne 0) { $maskRow + (4 - ($maskRow % 4)) } else { $maskRow }
    $xorSize = $n * $n * 4
    $andSize = $maskStride * $n
    # BITMAPINFOHEADER
    $bw.Write([int]40); $bw.Write([int]$n); $bw.Write([int]($n * 2))
    $bw.Write([int16]1); $bw.Write([int16]32)
    $bw.Write([int]0); $bw.Write([int]($xorSize + $andSize))
    $bw.Write([int]0); $bw.Write([int]0); $bw.Write([int]0); $bw.Write([int]0)
    # XOR 位图（自下而上，BGRA）
    for ($y = $n - 1; $y -ge 0; $y--) {
        for ($x = 0; $x -lt $n; $x++) {
            $c = $b.GetPixel($x, $y)
            # 图标像素需预乘 alpha 才是标准 32bpp ICO；GDI 也接受非预乘，这里按预乘写更保险
            $a = $c.A
            $r = [int]([Math]::Round($c.R * $a / 255.0))
            $g2 = [int]([Math]::Round($c.G * $a / 255.0))
            $b2 = [int]([Math]::Round($c.B * $a / 255.0))
            $bw.Write([byte]$b2); $bw.Write([byte]$g2); $bw.Write([byte]$r); $bw.Write([byte]$a)
        }
    }
    # AND 掩码：alpha=0 的像素置 1（完全透明），其余 0
    for ($y = $n - 1; $y -ge 0; $y--) {
        $row = New-Object 'byte[]' $maskStride
        for ($x = 0; $x -lt $n; $x++) {
            if ($b.GetPixel($x, $y).A -eq 0) {
                $row[[int][Math]::Floor($x / 8)] = $row[[int][Math]::Floor($x / 8)] -bor (0x80 -shr ($x % 8))
            }
        }
        $bw.Write($row, 0, $maskStride)
    }
    $bw.Flush()
    $bytes = $ms.ToArray()
    $ms.Dispose()
    return $bytes
}

$entries = @()
foreach ($n in $sizes) {
    $b = Resize-To $src $n
    if ($n -ge 128) { $data = Get-PngBytes $b } else { $data = Get-DibBytes $b $n }
    $entries += [pscustomobject]@{ Size = $n; Data = $data }
    $b.Dispose()
}

# ICONDIR + ICONDIRENTRY[]
$out = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter($out)
$bw.Write([int16]0); $bw.Write([int16]1); $bw.Write([int16]$entries.Count)
$offset = 6 + 16 * $entries.Count
foreach ($e in $entries) {
    $dim = if ($e.Size -ge 256) { 0 } else { $e.Size }
    $bw.Write([byte]$dim); $bw.Write([byte]$dim); $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([int16]1); $bw.Write([int16]32)
    $bw.Write([int]$e.Data.Length); $bw.Write([int]$offset)
    $offset += $e.Data.Length
}
foreach ($e in $entries) { $bw.Write($e.Data, 0, $e.Data.Length) }
$bw.Flush()
[System.IO.File]::WriteAllBytes($Ico, $out.ToArray())
$out.Dispose()
$src.Dispose()

"ICO 已生成：$Ico（$((Get-Item $Ico).Length) 字节，$($entries.Count) 个尺寸）"
