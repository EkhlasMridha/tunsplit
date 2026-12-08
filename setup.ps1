<#
.SYNOPSIS
  Build the TunSplit installer from this repository and start it.
.DESCRIPTION
  Downloads the third-party engines (hash-checked), builds TunSplit and creates
  dist\TunSplit-<version>-x64.msi, then opens the installer.
  Use -BuildOnly to create the .msi without opening it.
.EXAMPLE
  .\setup.ps1
.EXAMPLE
  .\setup.ps1 -BuildOnly
#>
param([switch]$BuildOnly)
$ErrorActionPreference = 'Stop'

foreach ($tool in 'cargo', 'python') {
    $found = Get-Command $tool -ErrorAction SilentlyContinue
    if (-not $found -and $tool -eq 'cargo') { $found = Test-Path "$env:USERPROFILE\.cargo\bin\cargo.exe" }
    if (-not $found) { throw "$tool was not found. Install the requirements listed in README.md, open a new PowerShell window and run .\setup.ps1 again." }
}

& (Join-Path $PSScriptRoot 'scripts\build.ps1') -SkipTests -NoBump

$msi = Get-ChildItem (Join-Path $PSScriptRoot 'dist') -Filter 'TunSplit-*-x64.msi' | Sort-Object LastWriteTime | Select-Object -Last 1
if (-not $msi) { throw 'The build finished but no installer was found in dist\.' }
if ($BuildOnly) {
    Write-Host "Installer ready: $($msi.FullName)" -ForegroundColor Green
} else {
    Write-Host "Starting the installer: $($msi.Name)" -ForegroundColor Green
    Start-Process msiexec.exe -ArgumentList "/i `"$($msi.FullName)`""
}
