<#
.SYNOPSIS
  Build TunSplit and its MSI installer.
.DESCRIPTION
  0. Bumps the patch version in Cargo.toml (unless -NoBump).
  1. Runs the workspace tests (unless -SkipTests).
  2. Renders the app icon set (tools/xtask icon).
  3. Builds the release app and service exes and stamps icon + version
     resources into them.
  4. Checks that both exes import only Windows system DLLs, and stages the
     OpenConnect 9.21 engine (third_party\oc-extract, hash-checked) into
     target\release\openconnect.
     It also stages the OpenVPN 2.6.23 engine and the ovpn-dco driver
     (official signed downloads, hash-checked) into target\release\openvpn.
  5. Regenerates THIRD_PARTY_LICENSES.md and the license RTF.
  6. Builds dist\TunSplit-<version>-x64.msi with WiX 3.14.
#>
param([switch]$SkipTests, [switch]$NoBump)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

function Invoke-Step($what, [scriptblock]$cmd) {
    Write-Host "==> $what" -ForegroundColor Cyan
    # Native tools write progress to stderr; judge them by exit code only.
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { & $cmd 2>&1 | ForEach-Object { Write-Host "    $_" } } finally { $ErrorActionPreference = $prev }
    if ($LASTEXITCODE -ne 0) { throw "$what failed (exit $LASTEXITCODE)" }
}

# Version: bump the patch number on every build (unless -NoBump).
# Windows Installer versions allow major/minor up to 255 and build up to 65535.
$toml = Join-Path $root 'Cargo.toml'
$text = [IO.File]::ReadAllText($toml)
$m = [regex]::Match($text, '(?m)^version\s*=\s*"(\d+)\.(\d+)\.(\d+)"')
if (-not $m.Success) { throw 'No version = "x.y.z" line in Cargo.toml' }
$version = '{0}.{1}.{2}' -f $m.Groups[1].Value, $m.Groups[2].Value, $m.Groups[3].Value
if (-not $NoBump) {
    $patch = [int]$m.Groups[3].Value + 1
    if ($patch -gt 65535) { throw 'Patch number would exceed 65535; raise the minor version by hand.' }
    $old = $version
    $version = '{0}.{1}.{2}' -f $m.Groups[1].Value, $m.Groups[2].Value, $patch
    $text = $text.Substring(0, $m.Index) + "version = `"$version`"" + $text.Substring($m.Index + $m.Length)
    [IO.File]::WriteAllText($toml, $text, (New-Object Text.UTF8Encoding $false))
    Write-Host "==> Version $old -> $version" -ForegroundColor Cyan
}

# Third-party engines and tools are not in git; fetch any that are missing (hash-checked).
& (Join-Path $PSScriptRoot 'restore.ps1')

if (-not $SkipTests) { Invoke-Step 'Tests' { cargo test --workspace -q -- --test-threads=1 } }
Invoke-Step 'Icon' { cargo run -q -p xtask -- icon }
# A copy running from the build folder locks the exe; close it (profiles are saved on disk).
$exePaths = @('TunSplit.exe', 'TunSplitService.exe') | ForEach-Object { Join-Path $root "target\release\$_" }
Get-Process TunSplit, TunSplitService -ErrorAction SilentlyContinue | Where-Object { $exePaths -contains $_.Path } | ForEach-Object {
    Write-Host "==> Closing running build copy (pid $($_.Id))" -ForegroundColor Cyan
    Stop-Process -Id $_.Id -Force; $_.WaitForExit(5000) | Out-Null
}
Invoke-Step 'Release build' { cargo build --release -p multivpn-desktop -p multivpn-service }
$exe = Join-Path $root 'target\release\TunSplit.exe'
$svc = Join-Path $root 'target\release\TunSplitService.exe'
Invoke-Step 'Stamp icon and version' { cargo run -q -p xtask -- stamp $exe 'TunSplit' }
Invoke-Step 'Stamp service' { cargo run -q -p xtask -- stamp $svc 'TunSplit Service' }

# Everything the exe loads must ship with Windows.
Write-Host '==> Dependency check' -ForegroundColor Cyan
$sysroot = (rustc --print sysroot).Trim()
$objdump = Get-ChildItem "$sysroot\lib\rustlib\*\bin\llvm-objdump.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($objdump) {
    foreach ($bin in $exe, $svc) {
        $dlls = & $objdump.FullName -p $bin | Select-String 'DLL Name: (.+)$' | ForEach-Object { $_.Matches[0].Groups[1].Value.Trim().ToLower() } | Sort-Object -Unique
        $missing = $dlls | Where-Object { -not (Test-Path (Join-Path "$env:WINDIR\System32" $_)) -and $_ -notlike 'api-ms-win-*' }
        if ($missing) { throw "$(Split-Path -Leaf $bin) imports DLLs that are not part of Windows: $($missing -join ', ')" }
        Write-Host "    $(Split-Path -Leaf $bin): $($dlls.Count) imports, all Windows system DLLs"
    }
} else {
    Write-Warning 'llvm-objdump not found (rustup component add llvm-tools); skipping the import check'
}

# The OpenConnect engine: an unmodified copy, checked against the hashes of the
# reviewed v9.21 build. Only the files the service needs are staged.
Write-Host '==> Stage OpenConnect engine' -ForegroundColor Cyan
$ocSrc = Join-Path $root 'third_party\oc-extract'
$engine = Join-Path $root 'target\release\openconnect'
$expected = @{
    'openconnect.exe' = 'CAB1D965E403E0B435E90506D358B6345894DA0360ADCD7E846E27A41F870D96'
    'wintun.dll'      = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
}
$engineFiles = 'openconnect.exe', 'libopenconnect-5.dll', 'libgnutls-30.dll', 'libnettle-8.dll', 'libhogweed-6.dll', 'libgmp-10.dll',
    'libtasn1-6.dll', 'libstoken-1.dll', 'libintl-8.dll', 'iconv.dll', 'libxml2-2.dll', 'zlib1.dll', 'liblz4.dll',
    'libwinpthread-1.dll', 'libgcc_s_seh-1.dll', 'wintun.dll'
foreach ($n in $engineFiles) { if (-not (Test-Path (Join-Path $ocSrc $n))) { throw "OpenConnect engine file missing: third_party\oc-extract\$n (run .\scripts\restore.ps1 -Force)" } }
foreach ($n in $expected.Keys) {
    $fh = (Get-FileHash (Join-Path $ocSrc $n) -Algorithm SHA256).Hash
    if ($fh -ne $expected[$n]) { throw "Unexpected hash for $n`: $fh" }
}
if (Test-Path $engine) { Remove-Item $engine -Recurse -Force }
New-Item -ItemType Directory -Force $engine | Out-Null
foreach ($n in $engineFiles) { Copy-Item (Join-Path $ocSrc $n) $engine }
Write-Host "    $($engineFiles.Count) files, hashes verified"

# The OpenVPN engine: unmodified files from the official, OpenVPN Inc.-signed
# OpenVPN-2.6.23-I002-amd64.msi (administrative extract), and the
# Microsoft-signed ovpn-dco 1.3.4 driver package. Every file is hash-pinned.
Write-Host '==> Stage OpenVPN engine' -ForegroundColor Cyan
$dl = Join-Path $root 'third_party\download'
$ovBin = Join-Path $dl 'openvpn\extract\OpenVPN\bin'
$dcoDir = Join-Path $dl 'ovpn-dco\extract'
$ovExpected = [ordered]@{
    'openvpn.exe'            = '100C2DA3996DDB0DA232487CB0BBADE3F8289D812370B8EFDDAC7A29F2B45401'
    'libssl-3-x64.dll'       = 'CB7857512908A494BE0D95F627CB4FFF6318794ECC659408FAFA5922197EBD9D'
    'libcrypto-3-x64.dll'    = '6D2C2D210A43290020F1CE009BB7982FFFF1F2C1EBBFA010D900AE1F460F1295'
    'libpkcs11-helper-1.dll' = '0F10125B0528792DB0876071CF6FD482789C23DC73B14D17A2E198501A194627'
    'vcruntime140.dll'       = 'C51C64DFB7C445ECF0001F69C27E13299DDCFBA0780EFA72B866A7487B7491C7'
    'tapctl.exe'             = '2C8A6B46E1F5252CDEF40B8A07A5AF3390C3DBB9EE22F27939DFF2F487842DA6'
}
$dcoExpected = [ordered]@{
    'win10\ovpn-dco.cat' = 'A711DE99907FAC33603B890D69A404159C2C3E53E84EC82724306451ACE3753A'
    'win10\ovpn-dco.inf' = '4C01DCB0DD992105FFA4CCB5DD63D2AA19DDE5B354E7832BF32530163F6A085C'
    'win10\ovpn-dco.sys' = '18FA004122F3411DE1FEB945064266A80EA53E666041DDD8EBD0F6A026827448'
    'win11\ovpn-dco.cat' = '4AF4C4FA77652F307F97E22F7633828F8B7DB5FB5133DF779D8E0CCCFD19C6CC'
    'win11\ovpn-dco.inf' = '4C01DCB0DD992105FFA4CCB5DD63D2AA19DDE5B354E7832BF32530163F6A085C'
    'win11\ovpn-dco.sys' = '2183CAFCF21EB0EDF36D6A9721CAF333352F1612A935AFA59DADDA6F15B6B553'
}
$ovEngine = Join-Path $root 'target\release\openvpn'
if (Test-Path $ovEngine) { Remove-Item $ovEngine -Recurse -Force }
New-Item -ItemType Directory -Force "$ovEngine\driver\win10", "$ovEngine\driver\win11" | Out-Null
foreach ($n in $ovExpected.Keys) {
    $src = Join-Path $ovBin $n
    if ((Get-FileHash $src).Hash -ne $ovExpected[$n]) { throw "Unexpected hash for OpenVPN file $n" }
    Copy-Item $src $ovEngine
}
foreach ($n in $dcoExpected.Keys) {
    $src = Join-Path $dcoDir $n
    if ((Get-FileHash $src).Hash -ne $dcoExpected[$n]) { throw "Unexpected hash for driver file $n" }
    Copy-Item $src (Join-Path "$ovEngine\driver" $n)
}
Copy-Item (Join-Path $dl 'openvpn\extract\OpenVPN\license.txt') (Join-Path $root 'third_party\licenses\OpenVPN-license.txt') -Force
Write-Host "    $($ovExpected.Count) engine files and $($dcoExpected.Count) driver files, hashes verified"

Invoke-Step 'Third-party license list' { python tools/third_party.py THIRD_PARTY_LICENSES.md }
Invoke-Step 'License RTF' { python tools/make_license_rtf.py LICENSE installer/license.rtf }

$wix = Join-Path $root 'third_party\download\wix314'

$obj = Join-Path $root 'target\wix'
New-Item -ItemType Directory -Force $obj, (Join-Path $root 'dist') | Out-Null
$msi = Join-Path $root "dist\TunSplit-$version-x64.msi"
$defs = @("-dVersion=$version", "-dBinDir=$root\target\release", "-dRootDir=$root", "-dAssetsDir=$root\src\multivpn-desktop\assets", "-dEngineDir=$engine", "-dOvpnDir=$ovEngine")
Invoke-Step 'WiX compile' { & "$wix\candle.exe" -nologo -arch x64 -ext WixUIExtension -ext WixUtilExtension @defs -out "$obj\\" installer\TunSplit.wxs }
Invoke-Step 'WiX link' { & "$wix\light.exe" -nologo -ext WixUIExtension -ext WixUtilExtension -cultures:en-us -spdb -out $msi "$obj\TunSplit.wixobj" }

$h = (Get-FileHash $msi -Algorithm SHA256).Hash
Write-Host "Built $msi ($([math]::Round((Get-Item $msi).Length / 1MB, 1)) MB)`nSHA-256 $h" -ForegroundColor Green
