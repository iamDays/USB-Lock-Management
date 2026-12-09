# build_exe.ps1 - Forwarding wrapper to canonical build\build_exe.ps1 (v4.1.8+)
$ErrorActionPreference = 'Stop'
$canonicalScript = Join-Path $PSScriptRoot 'build\build_exe.ps1'
if (-not (Test-Path -LiteralPath $canonicalScript)) {
    throw "Canonical build script not found: $canonicalScript"
}
& $canonicalScript @args
exit $LASTEXITCODE
