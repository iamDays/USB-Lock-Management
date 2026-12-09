# generate_icon.ps1 - Generates a crisp multi-resolution Padlock/USB .ico file
param(
    [Parameter(Mandatory = $true)][string]$OutputPath
)

Add-Type -AssemblyName System.Drawing

function New-RoundedRectPath {
    param([float]$X, [float]$Y, [float]$W, [float]$H, [float]$R)
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $R * 2.0
    $path.AddArc($X, $Y, $d, $d, 180, 90)
    $path.AddArc($X + $W - $d, $Y, $d, $d, 270, 90)
    $path.AddArc($X + $W - $d, $Y + $H - $d, $d, $d, 0, 90)
    $path.AddArc($X, $Y + $H - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

function New-PadlockPngBytes {
    param([int]$Size)

    $bmp = New-Object System.Drawing.Bitmap($Size, $Size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g   = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode     = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode   = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $s = [float]$Size

    # 1. Dark Navy Rounded Badge Background
    $pad    = $s * 0.05
    $bw     = $s - ($pad * 2.0)
    $radius = $s * 0.22
    $bgPath = New-RoundedRectPath -X $pad -Y $pad -W $bw -H $bw -R $radius

    $bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.PointF(0, 0)),
        (New-Object System.Drawing.PointF($s, $s)),
        [System.Drawing.Color]::FromArgb(255, 15, 23, 42),
        [System.Drawing.Color]::FromArgb(255, 30, 41, 59)
    )
    $g.FillPath($bgBrush, $bgPath)

    $borderPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(230, 56, 189, 248), [Math]::Max(1.0, ($s * 0.04)))
    $g.DrawPath($borderPen, $bgPath)

    # 2. Silver/Cyan Padlock Shackle (Top Arch)
    $shackleW   = $s * 0.34
    $shackleH   = $s * 0.32
    $shackleX   = ($s - $shackleW) / 2.0
    $shackleY   = $s * 0.20
    $shacklePen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 226, 232, 240), [Math]::Max(1.5, ($s * 0.085)))
    $shacklePen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $shacklePen.EndCap   = [System.Drawing.Drawing2D.LineCap]::Round

    $shacklePath = New-Object System.Drawing.Drawing2D.GraphicsPath
    $shacklePath.AddLine($shackleX, ($s * 0.48), $shackleX, ($shackleY + $shackleW / 2.0))
    $shacklePath.AddArc($shackleX, $shackleY, $shackleW, $shackleW, 180, 180)
    $shacklePath.AddLine(($shackleX + $shackleW), ($shackleY + $shackleW / 2.0), ($shackleX + $shackleW), ($s * 0.48))
    $g.DrawPath($shacklePen, $shacklePath)

    # 3. Golden Padlock Body
    $bodyW = $s * 0.52
    $bodyH = $s * 0.38
    $bodyX = ($s - $bodyW) / 2.0
    $bodyY = $s * 0.43
    $bodyR = $s * 0.08
    $bodyPath = New-RoundedRectPath -X $bodyX -Y $bodyY -W $bodyW -H $bodyH -R $bodyR

    $bodyBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.PointF($bodyX, $bodyY)),
        (New-Object System.Drawing.PointF($bodyX, ($bodyY + $bodyH))),
        [System.Drawing.Color]::FromArgb(255, 251, 191, 36),
        [System.Drawing.Color]::FromArgb(255, 217, 119, 6)
    )
    $g.FillPath($bodyBrush, $bodyPath)

    # 4. Dark Keyhole in Padlock Center
    $khR = $s * 0.055
    $khX = ($s / 2.0) - $khR
    $khY = $bodyY + ($bodyH * 0.26)
    $khBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 15, 23, 42))
    $g.FillEllipse($khBrush, $khX, $khY, ($khR * 2.0), ($khR * 2.0))

    $slotW = [Math]::Max(1.5, ($s * 0.055))
    $slotH = $bodyH * 0.32
    $g.FillRectangle($khBrush, (($s - $slotW) / 2.0), ($khY + $khR), $slotW, $slotH)

    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bytes = $ms.ToArray()

    $ms.Dispose()
    $khBrush.Dispose()
    $bodyBrush.Dispose()
    $bodyPath.Dispose()
    $shacklePath.Dispose()
    $shacklePen.Dispose()
    $borderPen.Dispose()
    $bgBrush.Dispose()
    $bgPath.Dispose()
    $g.Dispose()
    $bmp.Dispose()

    return ,$bytes
}

$sizes  = @(256, 48, 32, 16)
$frames = @()
foreach ($sz in $sizes) {
    $frames += ,@{ Size = $sz; Bytes = (New-PadlockPngBytes -Size $sz) }
}

$outDir = Split-Path -Parent $OutputPath
if ($outDir -and -not (Test-Path $outDir)) {
    New-Item -Path $outDir -ItemType Directory -Force | Out-Null
}

$fs = New-Object System.IO.FileStream($OutputPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
$bw = New-Object System.IO.BinaryWriter($fs)

# ICONDIR Header (Reserved=0, Type=1 Icon, Count=4)
$bw.Write([uint16]0)
$bw.Write([uint16]1)
$bw.Write([uint16]$frames.Count)

$offset = 6 + (16 * $frames.Count)
foreach ($f in $frames) {
    $dimByte = if ($f.Size -ge 256) { [byte]0 } else { [byte]$f.Size }
    $bw.Write($dimByte)                      # Width
    $bw.Write($dimByte)                      # Height
    $bw.Write([byte]0)                       # ColorCount
    $bw.Write([byte]0)                       # Reserved
    $bw.Write([uint16]1)                     # Planes
    $bw.Write([uint16]32)                    # BitCount
    $bw.Write([uint32]$f.Bytes.Length)       # BytesInRes
    $bw.Write([uint32]$offset)               # ImageOffset
    $offset += $f.Bytes.Length
}

foreach ($f in $frames) {
    $bw.Write($f.Bytes)
}

$bw.Flush()
$bw.Dispose()
$fs.Dispose()

