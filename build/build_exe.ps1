# build_exe.ps1 - Compiles Native C# GUI, preserves previous .exe under its true version,
# ensures strictly monotonic version upgrades, and rolls back version files on failure.
param(
    [switch]$SelfTest,
    [ValidateSet('Patch', 'Minor', 'Major')]
    [string]$Bump = 'Patch',
    [string]$SetVersion = '',
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

$buildDir = $PSScriptRoot
$rootDir  = Split-Path -Parent $buildDir
$distDir  = Join-Path $rootDir 'dist'
$outExe   = Join-Path $distDir 'USB Lock Management.exe'
$icoPath  = Join-Path $buildDir 'usblock.ico'
$manPath  = Join-Path $buildDir 'app.manifest'
$verCs    = Join-Path $buildDir 'VersionInfo.cs'

function Compare-SemVerTuple {
    param([int]$MajA, [int]$MinA, [int]$PatA, [int]$MajB, [int]$MinB, [int]$PatB)
    if ($MajA -ne $MajB) { return $MajA.CompareTo($MajB) }
    if ($MinA -ne $MinB) { return $MinA.CompareTo($MinB) }
    return $PatA.CompareTo($PatB)
}

function Update-MaxVersion {
    param([ref]$MaxMaj, [ref]$MaxMin, [ref]$MaxPat, [int]$CandMaj, [int]$CandMin, [int]$CandPat)
    if ($CandMaj -lt 1) { return }
    if ((Compare-SemVerTuple $CandMaj $CandMin $CandPat $MaxMaj.Value $MaxMin.Value $MaxPat.Value) -gt 0) {
        $MaxMaj.Value = $CandMaj
        $MaxMin.Value = $CandMin
        $MaxPat.Value = $CandPat
    }
}

if (-not $DryRun -and -not (Test-Path $distDir)) {
    New-Item -Path $distDir -ItemType Directory -Force | Out-Null
}

# 1. Determine true current highest version across dist\*.exe, VersionInfo.cs, and app.manifest
$curMajor = 3
$curMinor = 0
$curPatch = 0
$hasExisting = $false
$anyVersionFound = $false
$oldTag = ''

if (Test-Path $outExe) {
    $hasExisting = $true
    $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($outExe)
    if ($vi.FileMajorPart -ge 1) {
        $anyVersionFound = $true
        Update-MaxVersion ([ref]$curMajor) ([ref]$curMinor) ([ref]$curPatch) $vi.FileMajorPart $vi.FileMinorPart $vi.FileBuildPart
        $oldTag = "v$($vi.FileMajorPart).$($vi.FileMinorPart).$($vi.FileBuildPart)"
    }
}

# Scan every archived .exe in dist\ (both binary FileVersionInfo and filename tag)
if (Test-Path $distDir) {
    Get-ChildItem -Path $distDir -Filter '*.exe' -File -EA SilentlyContinue | ForEach-Object {
        $anyVersionFound = $true
        try {
            $fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($_.FullName)
            if ($fvi.FileMajorPart -ge 1) {
                Update-MaxVersion ([ref]$curMajor) ([ref]$curMinor) ([ref]$curPatch) $fvi.FileMajorPart $fvi.FileMinorPart $fvi.FileBuildPart
            }
        } catch { }
        if ($_.BaseName -match 'v(\d+)\.(\d+)(?:\.(\d+))?') {
            $mMaj = [int]$Matches[1]
            $mMin = [int]$Matches[2]
            $mPat = if ($Matches[3]) { [int]$Matches[3] } else { 0 }
            Update-MaxVersion ([ref]$curMajor) ([ref]$curMinor) ([ref]$curPatch) $mMaj $mMin $mPat
        }
    }
}

# Also read VersionInfo.cs and app.manifest as monotonic floor (prevents downgrade if dist\ is clean)
$origVerCs  = if (Test-Path $verCs)   { [System.IO.File]::ReadAllText($verCs,   [System.Text.Encoding]::UTF8) } else { $null }
$origManXml = if (Test-Path $manPath) { [System.IO.File]::ReadAllText($manPath, [System.Text.Encoding]::UTF8) } else { $null }

if ($origVerCs) {
    if ($origVerCs -match 'AssemblyFileVersion\("(\d+)\.(\d+)\.(\d+)\.\d+"\)') {
        $anyVersionFound = $true
        Update-MaxVersion ([ref]$curMajor) ([ref]$curMinor) ([ref]$curPatch) ([int]$Matches[1]) ([int]$Matches[2]) ([int]$Matches[3])
    } elseif ($origVerCs -match 'Short\s*=\s*"v(\d+)\.(\d+)\.(\d+)"') {
        $anyVersionFound = $true
        Update-MaxVersion ([ref]$curMajor) ([ref]$curMinor) ([ref]$curPatch) ([int]$Matches[1]) ([int]$Matches[2]) ([int]$Matches[3])
    }
}
if ($origManXml -and $origManXml -match '<assemblyIdentity\s+version="(\d+)\.(\d+)\.(\d+)\.\d+"') {
    $anyVersionFound = $true
    Update-MaxVersion ([ref]$curMajor) ([ref]$curMinor) ([ref]$curPatch) ([int]$Matches[1]) ([int]$Matches[2]) ([int]$Matches[3])
}

if ([string]::IsNullOrEmpty($oldTag)) {
    $oldTag = "v$curMajor.$curMinor.$curPatch"
}

# 2. Compute next strictly higher version
if (-not [string]::IsNullOrWhiteSpace($SetVersion)) {
    if ($SetVersion.Trim() -notmatch '^v?(\d+)\.(\d+)\.(\d+)$') {
        throw "Format -SetVersion tidak valid: '$SetVersion'. Gunakan format X.Y.Z (contoh: 3.3.0 atau v4.0.0)."
    }
    $nextMajor = [int]$Matches[1]
    $nextMinor = [int]$Matches[2]
    $nextPatch = [int]$Matches[3]
    if ((Compare-SemVerTuple $nextMajor $nextMinor $nextPatch $curMajor $curMinor $curPatch) -le 0) {
        throw ("Versi target v{0}.{1}.{2} harus lebih tinggi dari versi tertinggi saat ini v{3}.{4}.{5}." -f $nextMajor, $nextMinor, $nextPatch, $curMajor, $curMinor, $curPatch)
    }
} else {
    $nextMajor = $curMajor
    $nextMinor = $curMinor
    $nextPatch = $curPatch

    if ($Bump -eq 'Major') {
        $nextMajor = $curMajor + 1
        $nextMinor = 0
        $nextPatch = 0
    } elseif ($Bump -eq 'Minor') {
        $nextMinor = $curMinor + 1
        $nextPatch = 0
    } else {
        $nextPatch = if ($anyVersionFound) { $curPatch + 1 } else { 1 }
    }

    # Base-10 carry rule: v3.2.9 -> v3.3.0, v3.9.9 -> v4.0.0
    while ($nextPatch -ge 10) {
        $nextMinor = $nextMinor + 1
        $nextPatch = 0
    }
    while ($nextMinor -ge 10) {
        $nextMajor = $nextMajor + 1
        $nextMinor = 0
        $nextPatch = 0
    }
}

$curShort = "v$curMajor.$curMinor.$curPatch"
$newBare  = "$nextMajor.$nextMinor.$nextPatch"
$newShort = "v$newBare"
$newFour  = "$newBare.0"

if ($DryRun) {
    Write-Host ("DRYRUN: Current={0} | ArchiveTag={1} | Bump={2} | Next={3} ({4})" -f $curShort, $oldTag, $(if ($SetVersion) { "Set:$SetVersion" } else { $Bump }), $newShort, $newFour)
    exit 0
}

# 3. Ensure persistent RSA-2048 update signing keypair stored OUTSIDE the repo, DPAPI-encrypted (CurrentUser) with owner-only ACL
Add-Type -AssemblyName System.Security
$signDir = Join-Path $env:LOCALAPPDATA 'Daysproject\USBLockSigning'
$signKeyPath = Join-Path $signDir 'usblock_update_rsa2048.dpapi'
$signEntropy = [System.Text.Encoding]::UTF8.GetBytes('Daysproject.USBLock.UpdateRsa2048.v1')
if (-not (Test-Path $signDir)) {
    New-Item -Path $signDir -ItemType Directory -Force | Out-Null
}
# Harden signing directory ACL to current user + SYSTEM only (remove BUILTIN\Users & Authenticated Users)
$meSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$sysSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
try {
    $dirAcl = New-Object System.Security.AccessControl.DirectorySecurity
    $dirAcl.SetAccessRuleProtection($true, $false)
    $inh = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $dirAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($meSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inh, $prop, [System.Security.AccessControl.AccessControlType]::Allow)))
    $dirAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sysSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inh, $prop, [System.Security.AccessControl.AccessControlType]::Allow)))
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.DirectoryInfo]$signDir, $dirAcl)
    } else {
        [System.IO.Directory]::SetAccessControl($signDir, $dirAcl)
    }
} catch {
    throw ("Gagal memperketat ACL folder kunci penandatanganan ({0}): {1}" -f $signDir, $_.Exception.Message)
}

$rsaSigner = New-Object System.Security.Cryptography.RSACryptoServiceProvider(2048)
$rsaSigner.PersistKeyInCsp = $false
$plainBytes = $null
$privXml = $null
try {
    if (Test-Path $signKeyPath) {
        $encKey = [System.IO.File]::ReadAllBytes($signKeyPath)
        $plainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect($encKey, $signEntropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        $rsaSigner.FromXmlString([System.Text.Encoding]::UTF8.GetString($plainBytes))
    } else {
        $privXml = $rsaSigner.ToXmlString($true)
        $plainBytes = [System.Text.Encoding]::UTF8.GetBytes($privXml)
        $privXml = $null
        $encKey = [System.Security.Cryptography.ProtectedData]::Protect($plainBytes, $signEntropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        [System.IO.File]::WriteAllBytes($signKeyPath, $encKey)
    }
    # Ensure explicit owner+SYSTEM ACL directly on the key file as well
    try {
        $fileAcl = New-Object System.Security.AccessControl.FileSecurity
        $fileAcl.SetAccessRuleProtection($true, $false)
        $fileAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($meSid, [System.Security.AccessControl.FileSystemRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow)))
        $fileAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sysSid, [System.Security.AccessControl.FileSystemRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow)))
        if ($PSVersionTable.PSVersion.Major -ge 7) {
            [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.FileInfo]$signKeyPath, $fileAcl)
        } else {
            [System.IO.File]::SetAccessControl($signKeyPath, $fileAcl)
        }
    } catch {
        throw ("Gagal memperketat ACL file kunci ({0}): {1}" -f $signKeyPath, $_.Exception.Message)
    }
    $pubKeyXmlEscaped = $rsaSigner.ToXmlString($false).Replace('"', '""')
} catch {
    if ($null -ne $rsaSigner) { $rsaSigner.Dispose() }
    throw
} finally {
    $privXml = $null
    if ($null -ne $plainBytes) { [Array]::Clear($plainBytes, 0, $plainBytes.Length) }
}

function Add-UpdateSignatureOverlay {
    param([string]$ExePath, [System.Security.Cryptography.RSACryptoServiceProvider]$Rsa)
    $peBytes = [System.IO.File]::ReadAllBytes($ExePath)
    $sigBytes = $Rsa.SignData($peBytes, [System.Security.Cryptography.CryptoConfig]::MapNameToOID('SHA256'))
    $sigLen = $sigBytes.Length
    $lenHi = [byte](($sigLen -shr 8) -band 0xFF)
    $lenLo = [byte]($sigLen -band 0xFF)
    $magic = [System.Text.Encoding]::ASCII.GetBytes('DPULSIG1')
    $fs = [System.IO.File]::Open($ExePath, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $fs.Write($sigBytes, 0, $sigBytes.Length)
        $fs.WriteByte($lenHi)
        $fs.WriteByte($lenLo)
        $fs.Write($magic, 0, $magic.Length)
        $fs.Flush()
    } finally {
        $fs.Dispose()
    }
}

# Stamp VersionInfo.cs & app.manifest (auto-restored if compile or self-test fails)
$verCsContent = @"
// VersionInfo.cs - Auto-generated by build_exe.ps1 on each build
using System.Reflection;

[assembly: AssemblyTitle("USB Lock Management")]
[assembly: AssemblyDescription("USB Lock Management $newShort")]
[assembly: AssemblyCompany("Daysproject")]
[assembly: AssemblyProduct("USB Lock Management")]
[assembly: AssemblyCopyright("Copyright (c) Daysproject")]
[assembly: AssemblyVersion("$newFour")]
[assembly: AssemblyFileVersion("$newFour")]
[assembly: AssemblyInformationalVersion("$newBare")]

namespace Daysproject.USBLock
{
    internal static class BuildVersion
    {
        public const string Short = "$newShort";
        public const string AppTitle = "USB Lock Management";
        public const string UpdateSigningPublicKeyXml = @"$pubKeyXmlEscaped";
    }
}
"@

$interopCs = @(Get-ChildItem -Path (Join-Path $buildDir 'Interop') -Filter '*.cs' -File -EA SilentlyContinue | Sort-Object Name | ForEach-Object { $_.FullName })
$fleetCs   = @(Get-ChildItem -Path (Join-Path $buildDir 'Fleet')   -Filter '*.cs' -File -EA SilentlyContinue | Sort-Object Name | ForEach-Object { $_.FullName })
$engineCs  = @(Get-ChildItem -Path (Join-Path $buildDir 'Engine')  -Filter '*.cs' -File -EA SilentlyContinue | Sort-Object Name | ForEach-Object { $_.FullName })
$guardCs   = @(Get-ChildItem -Path (Join-Path $buildDir 'Guard')   -Filter '*.cs' -File -EA SilentlyContinue | Sort-Object Name | ForEach-Object { $_.FullName })
$uiCs      = @(Get-ChildItem -Path (Join-Path $buildDir 'UI')      -Filter '*.cs' -File -EA SilentlyContinue | Sort-Object Name | ForEach-Object { $_.FullName })
$testCs    = @(Get-ChildItem -Path (Join-Path $buildDir 'Tests')   -Filter '*.cs' -File -EA SilentlyContinue | Sort-Object Name | ForEach-Object { $_.FullName })
if ($interopCs.Count -eq 0 -or $fleetCs.Count -eq 0 -or $engineCs.Count -eq 0 -or $guardCs.Count -eq 0 -or $uiCs.Count -eq 0) {
    throw 'File sumber modular di build\Interop, Fleet, Engine, Guard, atau UI tidak ditemukan.'
}

$csFiles = @(
    $verCs,
    (Join-Path $buildDir 'Models.cs')
) + $interopCs + $fleetCs + $engineCs + $guardCs + $uiCs + @(
    (Join-Path $buildDir 'Program.cs')
)

$fwDir = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$platform = 'x64'
if (-not (Test-Path (Join-Path $fwDir 'csc.exe'))) {
    $fwDir = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319'
    $platform = 'x86'
}
$cscPath = Join-Path $fwDir 'csc.exe'
if (-not (Test-Path $cscPath)) {
    throw "Compiler csc.exe (.NET Framework 4.x) tidak ditemukan."
}

$refs = @(
    "/reference:$(Join-Path $fwDir 'System.Drawing.dll')",
    "/reference:$(Join-Path $fwDir 'System.Windows.Forms.dll')",
    "/reference:$(Join-Path $fwDir 'System.ServiceProcess.dll')",
    "/reference:$(Join-Path $fwDir 'System.Web.Extensions.dll')",
    "/reference:$(Join-Path $fwDir 'System.Xaml.dll')",
    "/reference:$(Join-Path $fwDir 'WPF\WindowsBase.dll')",
    "/reference:$(Join-Path $fwDir 'WPF\PresentationCore.dll')",
    "/reference:$(Join-Path $fwDir 'WPF\PresentationFramework.dll')"
)

$stageExe = Join-Path $distDir (".usblock_stage_" + [guid]::NewGuid().ToString('N') + ".tmp")
$committed = $false
$archivedPath = $null
$archivedMoved = $false
try {
    [System.IO.File]::WriteAllText($verCs, $verCsContent, [System.Text.Encoding]::UTF8)

    if ($origManXml) {
        $manXml = [regex]::Replace($origManXml, '(<assemblyIdentity\s+version=")[^"]+(")', "`${1}$newFour`${2}")
        [System.IO.File]::WriteAllText($manPath, $manXml, [System.Text.Encoding]::UTF8)
    }

    Write-Host '[1/3] Memastikan ikon aplikasi (usblock.ico)...'
    & (Join-Path $buildDir 'generate_icon.ps1') -OutputPath $icoPath

    Write-Host ("[2/3] Mengompilasi USB Lock Management {0} (dari {1})..." -f $newShort, $curShort)
    $hevaFlag = if ($platform -eq 'x64') { @('/highentropyva+') } else { @() }
    $cscArgs = @(
        '/nologo',
        '/target:winexe',
        '/optimize+',
        "/platform:$platform",
        "/out:$stageExe",
        "/win32icon:$icoPath",
        "/win32manifest:$manPath"
    ) + $hevaFlag + $refs + $csFiles

    & $cscPath @cscArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Kompilasi csc.exe gagal dengan kode $LASTEXITCODE"
    }

    # Sign compiled PE binary with RSA-2048 SHA-256 overlay (verified by Clients on auto-update)
    Add-UpdateSignatureOverlay -ExePath $stageExe -Rsa $rsaSigner

    # Verify binary version metadata embedded in compiled exe matches expected version
    $stageVi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($stageExe)
    if ($stageVi.FileVersion -ne $newFour -or $stageVi.ProductVersion -ne $newBare) {
        throw ("Verifikasi versi biner gagal: FileVersion='{0}' (harus '{1}'), ProductVersion='{2}' (harus '{3}')." -f $stageVi.FileVersion, $newFour, $stageVi.ProductVersion, $newBare)
    }

    if ($SelfTest) {
        Write-Host ("[TEST] Menguji kecepatan startup & validasi {0}..." -f $newShort)
        # V18-L5: Build & sign SelfTest binary inside private owner+SYSTEM ACL directory with PerMonitorV2 manifest
        $testDir = Join-Path $env:TEMP ("usblock_test_" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path $testDir | Out-Null
        try {
            $tdAcl = New-Object System.Security.AccessControl.DirectorySecurity
            $tdAcl.SetAccessRuleProtection($true, $false)
            $tdFlags = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
            $tdProp = [System.Security.AccessControl.PropagationFlags]::None
            $tdAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($meSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $tdFlags, $tdProp, [System.Security.AccessControl.AccessControlType]::Allow)))
            $tdAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sysSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $tdFlags, $tdProp, [System.Security.AccessControl.AccessControlType]::Allow)))
            if ($PSVersionTable.PSVersion.Major -ge 7) {
                [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.DirectoryInfo]$testDir, $tdAcl)
            } else {
                [System.IO.Directory]::SetAccessControl($testDir, $tdAcl)
            }
            if ($testCs.Count -eq 0) { throw 'File pengujian di build\Tests tidak ditemukan.' }
            $testExe = Join-Path $testDir "usblock_selftest.exe"
            $testArgs = @(
                '/nologo', '/define:SELF_TEST', '/target:exe', '/optimize+', "/platform:$platform",
                "/out:$testExe", "/win32icon:$icoPath", "/win32manifest:$manPath"
            ) + $hevaFlag + $refs + $csFiles + $testCs
            & $cscPath @testArgs
            if ($LASTEXITCODE -ne 0) { throw "Kompilasi self-test gagal." }
            Add-UpdateSignatureOverlay -ExePath $testExe -Rsa $rsaSigner
            $prevCompat = $env:__COMPAT_LAYER
            try {
                $env:__COMPAT_LAYER = 'RunAsInvoker'
                & $testExe -Portable -SelfTestGui
                if ($LASTEXITCODE -ne 0) { throw "SelfTestGui gagal dengan kode keluar $LASTEXITCODE" }
            } finally {
                if ($null -eq $prevCompat) { Remove-Item Env:\__COMPAT_LAYER -EA SilentlyContinue } else { $env:__COMPAT_LAYER = $prevCompat }
            }
        } finally {
            Remove-Item -Path $testDir -Recurse -Force -EA SilentlyContinue
        }
    }

    # 4. Archive existing .exe with its true embedded version tag (NEVER delete!) and place new build
    if (Test-Path $outExe) {
        $closeEvents = @('Global\DaysprojectUSBLockUpgradeClose', 'Local\DaysprojectUSBLockUpgradeClose')
        try {
            $ipcTok = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Daysproject\USBLock\VolatileIpc' -Name 'Token' -EA SilentlyContinue).Token
            if ($ipcTok -and ($ipcTok -match '^[0-9a-fA-F]{16,64}$')) {
                $closeEvents = @("Global\DaysprojectUSBLockUpgradeClose_$ipcTok") + $closeEvents
            }
        } catch { }
        $adminSidObj = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
        $sysSidObj = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
        foreach ($evName in $closeEvents) {
            try {
                $ev = [System.Threading.EventWaitHandle]::OpenExisting($evName, [System.Security.AccessControl.EventWaitHandleRights]::Modify -bor [System.Security.AccessControl.EventWaitHandleRights]::ReadPermissions)
                try {
                    $evOwner = $ev.GetAccessControl().GetOwner([System.Security.Principal.SecurityIdentifier])
                    if ($null -ne $evOwner -and ($evOwner.Equals($adminSidObj) -or $evOwner.Equals($sysSidObj))) {
                        [void]$ev.Set()
                    }
                } finally {
                    $ev.Dispose()
                }
            } catch { }
        }
        $normOutExe = [System.IO.Path]::GetFullPath($outExe)
        for ($w = 0; $w -lt 15; $w++) {
            $runningOut = $false
            foreach ($p in (Get-Process -EA SilentlyContinue | Where-Object { $_.ProcessName -like '*USB Lock*' })) {
                try {
                    $pPath = $p.MainModule.FileName
                    if ($pPath -and ([System.IO.Path]::GetFullPath($pPath) -ieq $normOutExe)) {
                        $runningOut = $true
                        break
                    }
                } catch { }
            }
            if (-not $runningOut) { break }
            Start-Sleep -Milliseconds 200
        }

        $baseArchive = Join-Path $distDir ("USB Lock Management {0}.exe" -f $oldTag)
        $archivedPath = $baseArchive
        $dupIdx = 2
        while (Test-Path $archivedPath) {
            $archivedPath = Join-Path $distDir ("USB Lock Management {0} ({1}).exe" -f $oldTag, $dupIdx)
            $dupIdx++
        }
        Write-Host ("[3/3] Menyimpan versi sebelumnya -> {0}" -f (Split-Path $archivedPath -Leaf))
        Move-Item -Path $outExe -Destination $archivedPath -Force
        $archivedMoved = $true
    }

    Move-Item -Path $stageExe -Destination $outExe -Force
    $committed = $true
} finally {
    if ($null -ne $rsaSigner) {
        $rsaSigner.Dispose()
    }
    if (Test-Path $stageExe) {
        Remove-Item -Path $stageExe -Force -EA SilentlyContinue
    }
    if (-not $committed) {
        if ($archivedMoved -and $archivedPath -and (Test-Path $archivedPath) -and -not (Test-Path $outExe)) {
            try { Move-Item -Path $archivedPath -Destination $outExe -Force } catch { }
        }
        if ($null -ne $origVerCs)  { [System.IO.File]::WriteAllText($verCs,   $origVerCs,  [System.Text.Encoding]::UTF8) }
        elseif (Test-Path $verCs)  { Remove-Item -Path $verCs -Force -EA SilentlyContinue }
        if ($null -ne $origManXml) { [System.IO.File]::WriteAllText($manPath, $origManXml, [System.Text.Encoding]::UTF8) }
    }
}

$exeInfo = Get-Item -Path $outExe
Write-Host ''
Write-Host '======================================================' -ForegroundColor Green
Write-Host ("  BUILD {0} BERHASIL!" -f $newShort) -ForegroundColor Green
if ($archivedPath) {
    Write-Host ("  Arsip Lama : {0}" -f $archivedPath) -ForegroundColor Yellow
}
Write-Host ("  Versi Baru : {0} ({1})" -f $exeInfo.FullName, $newFour)
Write-Host ("  Ukuran     : {0:N1} KB" -f ($exeInfo.Length / 1KB))
Write-Host '======================================================' -ForegroundColor Green
exit 0
