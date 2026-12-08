<#
.SYNOPSIS
  Download the third-party files that are not kept in git.
.DESCRIPTION
  Restores everything .gitignore leaves out of the repository that the build
  needs, from the official sources, and checks the SHA-256 of every download:

    third_party\oc-extract\      OpenConnect 9.21 Windows build (unpacked, not run)
    third_party\download\openvpn  OpenVPN 2.6.23 (official signed MSI, extracted)
    third_party\download\ovpn-dco ovpn-dco 1.3.4 driver package
    third_party\download\wix314   WiX Toolset 3.14 (builds the MSI)
    third_party\download\7zip     7-Zip 26.00 (only to unpack the OpenConnect installer)

  Nothing is installed and no installer is run: MSIs are unpacked with
  `msiexec /a` (administrative extract), the OpenConnect NSIS installer with 7-Zip.
  Files already present are kept, so running it again is quick. Use -Force to
  download everything again.

  build.ps1 runs this script itself; run it by hand to prepare a fresh clone.
.EXAMPLE
  .\scripts\restore.ps1
.EXAMPLE
  .\scripts\restore.ps1 -Force
#>
param([switch]$Force)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is very slow with the progress bar
$root = Split-Path -Parent $PSScriptRoot
$dl = Join-Path $root 'third_party\download'
$ocDir = Join-Path $root 'third_party\oc-extract'

if ($Force) {
    Write-Host '==> -Force: removing downloaded files' -ForegroundColor Cyan
    foreach ($p in $dl, $ocDir) { if (Test-Path $p) { Remove-Item $p -Recurse -Force } }
}
New-Item -ItemType Directory -Force $dl | Out-Null

function Get-Checked([string]$url, [string]$file, [string]$sha256) {
    if (-not (Test-Path $file)) {
        Write-Host "    downloading $url"
        New-Item -ItemType Directory -Force (Split-Path $file) | Out-Null
        Invoke-WebRequest $url -OutFile "$file.part" -UseBasicParsing
        Move-Item "$file.part" $file -Force
    }
    $h = (Get-FileHash $file -Algorithm SHA256).Hash
    if ($h -ne $sha256) {
        Remove-Item $file -Force
        throw "Unexpected SHA-256 for $(Split-Path -Leaf $file): $h (expected $sha256). The file was deleted; run the script again."
    }
}
function Expand-Msi([string]$msi, [string]$target) {
    $p = Start-Process msiexec.exe -ArgumentList "/a `"$msi`" /qn TARGETDIR=`"$target`"" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Extracting $(Split-Path -Leaf $msi) failed (msiexec exit $($p.ExitCode))" }
}

# 1. OpenConnect 9.21: CI artifact of the v9.21 tag (the project publishes no other Windows build).
Write-Host '==> OpenConnect 9.21 engine' -ForegroundColor Cyan
$ocWant = @{
    'openconnect.exe' = 'CAB1D965E403E0B435E90506D358B6345894DA0360ADCD7E846E27A41F870D96'
    'wintun.dll'      = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
}
if (-not (Test-Path (Join-Path $ocDir 'openconnect.exe'))) {
    $ocZip = Join-Path $dl 'oc-v9.21.zip'
    Get-Checked 'https://gitlab.com/openconnect/openconnect/-/jobs/artifacts/v9.21/download?job=MinGW64/GnuTLS' $ocZip '4E314F8C37C42995F87D530CE59497C6BCFD94E8DBC0A267D971CC6112294736'
    $ocZipDir = Join-Path $dl 'oc-v9.21'
    if (-not (Test-Path $ocZipDir)) { Expand-Archive $ocZip $ocZipDir -Force }
    $nsis = Join-Path $ocZipDir 'openconnect-installer-MinGW64-GnuTLS-v9.21.exe'
    if ((Get-FileHash $nsis).Hash -ne '6EE9E8EB9BC59EF70BB0717DF7F99703F8A2CCD11D8E45D58A61F9A2E6EF7D00') { throw 'Unexpected hash for the OpenConnect installer' }

    # 7-Zip unpacks the NSIS installer without running it. Use an installed copy if there is one.
    $7z = @((Get-Command 7z.exe -ErrorAction SilentlyContinue).Source, "$env:ProgramFiles\7-Zip\7z.exe", (Join-Path $dl '7zip\Files\7-Zip\7z.exe')) |
        Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
    if (-not $7z) {
        $7zMsi = Join-Path $dl '7z-x64.msi'
        Get-Checked 'https://www.7-zip.org/a/7z2600-x64.msi' $7zMsi 'C388D0444871CA11B21237001AF158CFDDAD7E137851795E5B65CEE69B518495'
        Expand-Msi $7zMsi (Join-Path $dl '7zip')
        $7z = Join-Path $dl '7zip\Files\7-Zip\7z.exe'
    }
    & $7z x -y "-o$ocDir" $nsis | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "7-Zip could not unpack the OpenConnect installer (exit $LASTEXITCODE)" }
}
foreach ($n in $ocWant.Keys) {
    if ((Get-FileHash (Join-Path $ocDir $n)).Hash -ne $ocWant[$n]) { throw "Unexpected hash for third_party\oc-extract\$n. Delete that folder and run again." }
}
Write-Host '    third_party\oc-extract ready, hashes verified'

# 2. OpenVPN 2.6.23: the official installer signed by OpenVPN Inc.
Write-Host '==> OpenVPN 2.6.23 engine' -ForegroundColor Cyan
$ovMsi = Join-Path $dl 'openvpn\OpenVPN-2.6.23-I002-amd64.msi'
Get-Checked 'https://swupdate.openvpn.org/community/releases/OpenVPN-2.6.23-I002-amd64.msi' $ovMsi '31809E97DEBE44C12BE06ED892C2A43E55B67B31CB852827B7EC8F2D6C0B8DC6'
if (-not (Test-Path (Join-Path $dl 'openvpn\extract\OpenVPN\bin\openvpn.exe'))) { Expand-Msi $ovMsi (Join-Path $dl 'openvpn\extract') }
Write-Host '    ready'

# 3. ovpn-dco 1.3.4: the Microsoft-signed driver package.
Write-Host '==> ovpn-dco 1.3.4 driver' -ForegroundColor Cyan
$dcoZip = Join-Path $dl 'ovpn-dco\ovpn-dco-win-1.3.4-amd64.zip'
Get-Checked 'https://github.com/OpenVPN/ovpn-dco-win/releases/download/1.3.4/ovpn-dco-win-1.3.4-amd64.zip' $dcoZip '2C2E9F7DF5B3B35F246F213F58E928C3629FEF0585D8C79B135A9F4EA3B0BB41'
if (-not (Test-Path (Join-Path $dl 'ovpn-dco\extract\win10\ovpn-dco.sys'))) { Expand-Archive $dcoZip (Join-Path $dl 'ovpn-dco\extract') -Force }
Write-Host '    ready'

# 4. WiX 3.14: builds the MSI.
Write-Host '==> WiX Toolset 3.14' -ForegroundColor Cyan
$wix = Join-Path $dl 'wix314'
if (-not (Test-Path (Join-Path $wix 'candle.exe'))) {
    $wixZip = Join-Path $dl 'wix314-binaries.zip'
    Get-Checked 'https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip' $wixZip '6AC824E1642D6F7277D0ED7EA09411A508F6116BA6FAE0AA5F2C7DAA2FF43D31'
    Expand-Archive $wixZip $wix -Force
}
Write-Host '    ready'

Write-Host 'All third-party files restored.' -ForegroundColor Green
