<#
.SYNOPSIS
  End-to-end test: two simultaneous OpenConnect tunnels against the local
  Docker ocserv test bed, through the running MultiVPN service.
.DESCRIPTION
  Needs: an elevated shell, `docker compose up -d` in this folder, and the
  service running (TunSplitService.exe console, or the installed service).
  Uses only the test-bed profiles lab-a / lab-b and test credentials.
  Prints PASS/FAIL per check and exits non-zero on any failure.
#>
param(
    [string]$Ctl = (Join-Path $PSScriptRoot '..\target\debug\xtask.exe'),
    [string]$OpenConnect = (Join-Path $PSScriptRoot '..\target\debug\openconnect\openconnect.exe')
)
# Native tools write progress to stderr; every result is checked explicitly.
$ErrorActionPreference = 'Continue'
$script:fail = 0
$script:results = New-Object System.Collections.Generic.List[string]

function Check([string]$name, [bool]$ok, [string]$detail = '') {
    $line = '{0}  {1}{2}' -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $name, $(if ($detail) { "  ($detail)" } else { '' })
    if (-not $ok) { $script:fail++ }
    $script:results.Add($line)
    Write-Host $line -ForegroundColor $(if ($ok) { 'Green' } else { 'Red' })
}
function Ipc($body) { ($body | ConvertTo-Json -Compress -Depth 6) | & $Ctl ipc - | ConvertFrom-Json }
function Status($id) { (Ipc @{ op = 'getStatus' }).sessions | Where-Object profileId -eq $id }
function WaitState($id, [string[]]$states, [int]$sec) {
    $t = [Diagnostics.Stopwatch]::StartNew()
    while ($t.Elapsed.TotalSeconds -lt $sec) { $s = Status $id; if ($s -and $states -contains $s.state) { return $s }; Start-Sleep -Milliseconds 500 }
    return (Status $id)
}
function Connect($id, $pw) {
    $r = Ipc @{ op = 'connect'; profileId = $id }
    if ($r.kind -eq 'authPrompt') { $r = Ipc @{ op = 'submitAuth'; profileId = $id; formId = $r.formId; fields = @(@{ name = 'password'; value = $pw }) } }
    $r
}
function Web($u) { try { (Invoke-WebRequest $u -UseBasicParsing -TimeoutSec 5).Content.Trim() } catch { "ERR: $($_.Exception.Message)" } }
function Via($ip) { (Find-NetRoute -RemoteIPAddress $ip -ErrorAction SilentlyContinue | Where-Object DestinationPrefix | Select-Object -First 1) }
function Pin($port) {
    $out = 'x' | & $OpenConnect --non-inter --passwd-on-stdin -u probe --authenticate "https://127.0.0.1:$port" 2>&1 | Out-String
    ([regex]::Match($out, 'pin-sha256:[A-Za-z0-9+/=]+')).Value
}
function Profile($id, $name, $port, $user, $pin, $rules) {
    @{ id = $id; name = $name; server = '127.0.0.1'; port = $port; username = $user; serverCertPin = $pin; dtlsEnabled = $false
       reconnect = @{ enabled = $true; initialDelaySecs = 10; maxDelaySecs = 30; maxAttempts = 3 }
       rules = $rules }
}

Write-Host '== setup' -ForegroundColor Cyan
Check 'service answers ping' ((Ipc @{ op = 'ping' }).kind -eq 'pong')
$pa = Pin 4431; $pb = Pin 4432
Check 'test servers reachable (certificate pins read)' ($pa -and $pb) "$pa / $pb"
$A = Profile 'lab-a' 'Lab A' 4431 'alice' $pa @(@{ type = 'domain'; value = 'abc.example.com' }, @{ type = 'wildcard'; value = '*.example.com' }, @{ type = 'cidr'; value = '10.210.0.0/24' })
$B = Profile 'lab-b' 'Lab B' 4432 'bob' $pb @(@{ type = 'wildcard'; value = '*.example2.com' }, @{ type = 'cidr'; value = '10.220.0.0/24' })
Check 'profiles saved' (((Ipc @{ op = 'saveProfile'; profile = $A }).kind -eq 'ok') -and ((Ipc @{ op = 'saveProfile'; profile = $B }).kind -eq 'ok'))
foreach ($id in 'lab-a', 'lab-b') { if ((Status $id).state -notin $null, 'Disconnected', 'Failed') { Ipc @{ op = 'disconnect'; profileId = $id } | Out-Null; WaitState $id 'Disconnected' 20 | Out-Null } }

Write-Host '== two tunnels at once' -ForegroundColor Cyan
Connect 'lab-a' 'test-pass-a' | Out-Null
Connect 'lab-b' 'test-pass-b' | Out-Null
$sa = WaitState 'lab-a' 'Connected' 40; $sb = WaitState 'lab-b' 'Connected' 40
Check 'Lab A connected' ($sa.state -eq 'Connected') "$($sa.tunnelIpv4) $($sa.lastError)"
Check 'Lab B connected' ($sb.state -eq 'Connected') "$($sb.tunnelIpv4) $($sb.lastError)"
Check 'leak protection active on both' ($sa.leakProtectionActive -and $sb.leakProtectionActive)

Write-Host '== routing' -ForegroundColor Cyan
$r = Via '10.210.0.10'; Check 'CIDR rule A -> MultiVPN-lab-a' ($r.InterfaceAlias -eq 'MultiVPN-lab-a') "$($r.DestinationPrefix) on $($r.InterfaceAlias)"
Check 'HTTP through A' ((Web 'http://10.210.0.10/') -like '*site A (10.210.0.10)*')
$r = Via '10.220.0.10'; Check 'CIDR rule B -> MultiVPN-lab-b' ($r.InterfaceAlias -eq 'MultiVPN-lab-b') "$($r.DestinationPrefix) on $($r.InterfaceAlias)"
Check 'HTTP through B' ((Web 'http://10.220.0.10/') -like '*site B (10.220.0.10)*')
Clear-DnsClientCache
$r = Via '172.30.1.10'; Check 'before lookup, 172.30.1.10 is not routed to a VPN' ($r.InterfaceAlias -notlike 'MultiVPN-*') "$($r.InterfaceAlias)"
$d = Resolve-DnsName abc.example.com -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object Type -eq 'A'
Check 'hostname rule resolved by the VPN DNS' ($d.IPAddress -eq '172.30.1.10') "$($d.IPAddress)"
$r = Via '172.30.1.10'; Check 'DNS-derived host route via A' ($r.InterfaceAlias -eq 'MultiVPN-lab-a' -and $r.DestinationPrefix -eq '172.30.1.10/32') "$($r.DestinationPrefix) on $($r.InterfaceAlias)"
Check 'HTTP by name through A' ((Web 'http://abc.example.com/') -like '*site A extra*')
Check 'wildcard *.example.com -> A' ((Web 'http://app.example.com/') -like '*site A (10.210.0.10)*')
Check 'wildcard *.example2.com -> B (DNS route)' ((Web 'http://portal.example2.com/') -like '*site B extra*')
$r = Via '172.30.2.10'; Check 'B host route on MultiVPN-lab-b' ($r.InterfaceAlias -eq 'MultiVPN-lab-b') "$($r.DestinationPrefix) on $($r.InterfaceAlias)"
$six = Resolve-DnsName abc.example.com -Type AAAA -DnsOnly -ErrorAction SilentlyContinue | Where-Object Type -eq 'AAAA'
Check 'no IPv6 answers for VPN names' (-not $six)
$def = Via '8.8.8.8'; Check 'other traffic stays on the normal network' ($def.InterfaceAlias -notlike 'MultiVPN-*' -and $def.DestinationPrefix -eq '0.0.0.0/0') "$($def.InterfaceAlias)"
Check 'still exactly one default route' (@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count -eq 1)

Write-Host '== drop of A (OpenConnect killed)' -ForegroundColor Cyan
$p = Get-CimInstance Win32_Process -Filter "Name='openconnect.exe'" | Where-Object CommandLine -like '*MultiVPN-lab-a*'
Stop-Process -Id $p.ProcessId -Force
Start-Sleep -Seconds 3
Check 'A traffic blocked while down (no leak to Wi-Fi)' ((Web 'http://10.210.0.10/') -like 'ERR*')
$d = Resolve-DnsName abc.example.com -Type A -DnsOnly -ErrorAction SilentlyContinue
Check 'A names not resolved by public DNS while down' (-not $d)
Check 'B unaffected' ((Web 'http://10.220.0.10/') -like '*site B*')
$sa = WaitState 'lab-a' 'Connected' 60
Check 'A reconnected automatically' ($sa.state -eq 'Connected') "$($sa.state) $($sa.lastError)"
Check 'HTTP through A again' ((Web 'http://abc.example.com/') -like '*site A extra*')

Write-Host '== clean disconnect' -ForegroundColor Cyan
$log = "$env:ProgramData\MultiVPN Manager\logs\service.log"
$logLines = @(Get-Content $log).Count
Ipc @{ op = 'disconnect'; profileId = 'lab-a' } | Out-Null
$sa = WaitState 'lab-a' 'Disconnected' 20
Check 'A disconnected' ($sa.state -eq 'Disconnected')
Start-Sleep -Seconds 1
$new = @(Get-Content $log | Select-Object -Skip $logLines)
Check 'A logged out by Ctrl+C (no forced kill)' (-not ($new -match 'did not exit')) "$(($new -match 'exited') -join ' ')"
Check 'no phantom adapter left' (-not (Get-PnpDevice -Class Net -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'SWD\WINTUN*' -and $_.Status -ne 'OK' }))
Check 'A routes removed' (-not (Get-NetRoute -DestinationPrefix '10.210.0.0/24' -ErrorAction SilentlyContinue))
Check 'A NRPT rule removed' (-not (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\MultiVPN-lab-a'))
Check 'B still connected' ((Web 'http://10.220.0.10/') -like '*site B*')
Ipc @{ op = 'disconnect'; profileId = 'lab-b' } | Out-Null
$sb = WaitState 'lab-b' 'Disconnected' 20
Check 'B disconnected' ($sb.state -eq 'Disconnected')
Check 'all MultiVPN NRPT rules gone' (-not (Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig' -ErrorAction SilentlyContinue | Where-Object PSChildName -like 'MultiVPN-*'))
Check 'no MultiVPN adapters left' (-not (Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object Name -like 'MultiVPN-*'))

Write-Host '== wrong password' -ForegroundColor Cyan
Connect 'lab-a' 'wrong-password' | Out-Null
$sa = WaitState 'lab-a' 'Failed' 30
Check 'wrong password fails without retry loop' ($sa.state -eq 'Failed' -and $sa.lastError -like '*sign-in failed*') "$($sa.state): $($sa.lastError)"

Write-Host ''
Write-Host ("{0} checks, {1} failed" -f $script:results.Count, $script:fail) -ForegroundColor $(if ($script:fail) { 'Red' } else { 'Green' })
exit $script:fail
