<#
.SYNOPSIS
  Installer test (needs an elevated shell and the Docker test bed running):
  install or upgrade the MSI, check the service, run e2e.ps1 against the
  installed service, check the certificate-pin message, uninstall and check
  that nothing is left, then (with -Reinstall) install again.
#>
param(
    [Parameter(Mandatory)] [string]$Msi,
    [string]$Out = (Join-Path $PSScriptRoot 'install-test-result.txt'),
    [switch]$Reinstall
)
$ErrorActionPreference = 'Continue'
$fail = 0
$lines = New-Object System.Collections.Generic.List[string]
function Say($s) { $lines.Add($s); Write-Host $s }
function Check([string]$name, [bool]$ok, [string]$detail = '') {
    if (-not $ok) { $script:fail++ }
    Say ('{0}  {1}{2}' -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $name, $(if ($detail) { "  ($detail)" } else { '' }))
}
$dir = 'C:\Program Files\TunSplit'
$ctl = Join-Path $PSScriptRoot '..\target\debug\xtask.exe'
function Ipc($b) { ($b | ConvertTo-Json -Compress -Depth 6) | & $ctl ipc - | ConvertFrom-Json }
function MsiRun($what, $log) { (Start-Process msiexec.exe -ArgumentList ("$what /qn /norestart /l*v `"$log`"") -Wait -PassThru).ExitCode }
$logDir = Split-Path $Out

Say "Installer test $(Get-Date -Format s) on $([Environment]::OSVersion.VersionString)"
Say "MSI: $Msi  SHA-256 $((Get-FileHash $Msi).Hash)"
$before = (Get-CimInstance Win32_Product -Filter "Name='TunSplit'").Version
Say "Installed before: $(if ($before) { $before } else { 'none' })"

Say '== install'
$code = MsiRun "/i `"$Msi`"" (Join-Path $logDir 'install.log')
Check 'msiexec install' ($code -eq 0) "exit $code"
$svc = Get-CimInstance Win32_Service -Filter "Name='TunSplitService'"
Check 'service installed, running, automatic, LocalSystem' ($svc.State -eq 'Running' -and $svc.StartMode -eq 'Auto' -and $svc.StartName -eq 'LocalSystem') "$($svc.State) $($svc.StartMode) $($svc.StartName)"
$fa = (sc.exe qfailure TunSplitService) -join ' '
Check 'service restarts after a crash' ($fa -match 'RESTART') ''
$expect = 'TunSplit.exe', 'TunSplitService.exe', 'openconnect\openconnect.exe', 'openconnect\wintun.dll', 'openconnect\libgnutls-30.dll', 'licenses\ENGINE-NOTICE.md', 'licenses\LGPL-2.1.txt'
$missing = $expect | Where-Object { -not (Test-Path (Join-Path $dir $_)) }
Check 'files installed' (-not $missing) "$(@(Get-ChildItem $dir -Recurse -File).Count) files$(if ($missing) { '; missing ' + ($missing -join ', ') })"
Check 'hook script written by the service' (Test-Path "$dir\multivpn-hook.js")
for ($i = 0; $i -lt 20 -and -not (Test-Path '\\.\pipe\MultiVpnManager.v1'); $i++) { Start-Sleep -Milliseconds 500 }
$pong = Ipc @{ op = 'ping' }
Check 'service answers on its pipe' ($pong.kind -eq 'pong') "version $($pong.service_version)"
Check 'service uses the bundled engine' ((Select-String "$env:ProgramData\MultiVPN Manager\logs\service.log" -Pattern 'OpenConnect engine: (.+)$' | Select-Object -Last 1).Matches[0].Groups[1].Value -like "$dir\openconnect\openconnect.exe")

Say '== end-to-end against the installed service'
$e2e = & (Join-Path $PSScriptRoot 'e2e.ps1') -Ctl $ctl -OpenConnect "$dir\openconnect\openconnect.exe" 6>&1 2>&1 | ForEach-Object { "$_" }
$e2e | Where-Object { $_ -match '^(PASS|FAIL|==|\d+ checks)' } | ForEach-Object { Say "  $_" }
Check 'e2e.ps1 all checks' ($LASTEXITCODE -eq 0) "exit $LASTEXITCODE"

Say '== untrusted server certificate'
$p = @{ id = 'lab-nopin'; name = 'Lab no pin'; server = '127.0.0.1'; port = 4431; username = 'alice'; dtlsEnabled = $false
        reconnect = @{ enabled = $false; initialDelaySecs = 2; maxDelaySecs = 10; maxAttempts = 1 }
        rules = @(@{ type = 'cidr'; value = '10.230.0.0/24' }) }
Ipc @{ op = 'saveProfile'; profile = $p } | Out-Null
$r = Ipc @{ op = 'connect'; profileId = 'lab-nopin' }
Ipc @{ op = 'submitAuth'; profileId = 'lab-nopin'; formId = $r.formId; fields = @(@{ name = 'password'; value = 'test-pass-a' }) } | Out-Null
for ($i = 0; $i -lt 30; $i++) { $s = (Ipc @{ op = 'getStatus' }).sessions | Where-Object profileId -eq 'lab-nopin'; if ($s.state -eq 'Failed') { break }; Start-Sleep 1 }
Check 'unpinned server refused, error shows the pin' ($s.state -eq 'Failed' -and $s.lastError -match 'pin-sha256:') "$($s.state): $($s.lastError)"
Ipc @{ op = 'deleteProfile'; profileId = 'lab-nopin' } | Out-Null

Say '== uninstall'
$code = MsiRun "/x `"$Msi`"" (Join-Path $logDir 'uninstall.log')
Check 'msiexec uninstall' ($code -eq 0) "exit $code"
Check 'service removed' (-not (Get-Service TunSplitService -ErrorAction SilentlyContinue))
Check 'install folder removed' (-not (Test-Path $dir)) $(if (Test-Path $dir) { (Get-ChildItem $dir -Recurse | ForEach-Object FullName) -join ', ' })
Check 'no MultiVPN NRPT rules' (-not (Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig' -ErrorAction SilentlyContinue | Where-Object PSChildName -like 'MultiVPN-*'))
Check 'no MultiVPN adapters' (-not (Get-PnpDevice -Class Net -ErrorAction SilentlyContinue | Where-Object FriendlyName -like 'MultiVPN-*') -and -not (Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object Name -like 'MultiVPN-*'))
Check 'no routes to the test networks' (-not (Get-NetRoute -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in '10.210.0.0/24', '10.220.0.0/24', '172.30.1.10/32', '172.30.2.10/32' }))
Check 'no openconnect.exe left running' (-not (Get-Process openconnect -ErrorAction SilentlyContinue | Where-Object Path -like "$dir*"))
Check 'still one default route' (@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count -eq 1)

if ($Reinstall) {
    Say '== reinstall'
    $code = MsiRun "/i `"$Msi`"" (Join-Path $logDir 'reinstall.log')
    Check 'reinstall' ($code -eq 0 -and (Get-Service TunSplitService).Status -eq 'Running') "exit $code"
}
Say ''
Say "$($lines | Where-Object { $_ -match '^(PASS|FAIL)' } | Measure-Object | ForEach-Object Count) checks, $fail failed"
$lines | Set-Content $Out -Encoding utf8
exit $fail
