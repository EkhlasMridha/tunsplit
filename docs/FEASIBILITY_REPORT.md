# MultiVPN Manager — Feasibility Report (Stage 1)

Status: **In progress.** Environment inspection is done. The proof of concept (two simultaneous tunnels) has **not** been run yet, because it needs the approvals listed in §8.
Inspection date: 2026-12-03. Every finding below comes from commands run on this machine. Nothing is assumed.

## 1. Environment (verified)

| Item | Finding | How verified |
|---|---|---|
| OS | Windows 11 Pro 10.0.26300, x64 | `Win32_OperatingSystem` |
| Elevation | Current shell is **not** elevated | `WindowsPrincipal.IsInRole(Administrator)` = False |
| .NET SDK | **Not installed** (`dotnet` not on PATH, no `C:\Program Files\dotnet`) | `Get-Command`, `Test-Path` |
| Visual Studio / Build Tools | Not installed (no `vswhere.exe`). Only VSTA 2019 and the SSMS isolated shell are present | Uninstall registry |
| WiX | Not installed | `Get-Command wix` |
| git, winget | Present | `Get-Command` |
| Docker Desktop + WSL2 | Present (`docker-desktop` distro, stopped) | `wsl -l -v`, `Get-Command docker` |
| Hyper-V | Default Switch exists. `Get-VM` needs admin | `Get-NetAdapter`, `Get-VM` |
| pktmon | Present (`C:\WINDOWS\system32\PktMon.exe`) | `Get-Command` |
| Disk | C: 111 GB free, D: 61 GB free | `Win32_LogicalDisk` |

## 2. Installed OpenConnect (verified)

- **OpenConnect-GUI 1.5.3**, at `C:\Program Files (x86)\OpenConnect-GUI`.
- It is a **32-bit** program (PE machine `0x14C`, i386), built on Qt5.
- **There is no `openconnect.exe` CLI.** The GUI embeds `libopenconnect-5.dll`. The version strings in that DLL show **OpenConnect v7.08** (released 2016).
- It ships a TAP-Windows installer (`Drivers\tap-windows.exe`) and **no Wintun**. OpenConnect added Wintun support in v9.x, so 7.08 can only use TAP.
- Its network script is `vpnc-script.js`. It runs under WSH and uses `route.exe` and `netsh` through `cmd /C`.
- It runs in single-instance mode (`Settings\singleInstanceMode=true`), so it handles one VPN session at a time.

### 2.1 Why the bundled `vpnc-script.js` is unsafe for multiple VPNs (from reading the source)

| Line | Behaviour | Problem with simultaneous VPNs |
|---|---|---|
| 78 | Finds the default gateway with a regex on the first `0.0.0.0` line of `route print` | Can pick up another tunnel's route |
| 124 | `route add <VPNGATEWAY> mask 255.255.255.255 <gw>` | Never removed if the session crashes |
| 138 | `netsh ... set interface <idx> metric=1` on full-tunnel sessions | Changes the global interface ordering |
| 175 | `route add net mask m <internal_gw>`, with the next hop guessed as network+1 | Gives no interface, so the route can bind to the wrong adapter |
| 234–235 | On disconnect: `route delete 0.0.0.0 mask 0.0.0.0`, then re-adds it | **Deletes every default route on the machine, including other VPNs' routes and other adapters'** |
| 248 | `route delete <network>` with no interface or next hop | **Deletes the same prefix from every interface, including another VPN's route** |
| 211 | With no IPv6 split list, adds `2000::/3` through the VPN | Hijacks all global IPv6 traffic |
| 62 | Builds command strings and passes them to `cmd /C` | Command injection if a server-pushed value contains shell metacharacters |

**Conclusion:** the installed engine is **not suitable** for this application. As the requirements say (§4, §13), the application must not use the default scripts. It needs its own network-configuration path.

### 2.2 OpenConnect-GUI profile storage (verified, values with secrets were not read)

- Profiles are stored as Qt `QSettings` in the registry, under `HKCU\Software\OpenConnect-GUI Team\OpenConnect-GUI\server:<name>`.
- Fields: `server`, `username`, `groupname`, `password`, `ca-cert`, `client-cert`, `client-key`, `server-hash` (a pinned certificate hash as a `@ByteArray`), `server-hash-algo`, `token-str`, `token-type`, `protocol-id`, `disable-udp`, `reconnect-timeout`, `dtls_attempt_period`, `batch`, `proxy`, `minimize-on-connect`.
- Four profile keys exist. Two are filled in (names omitted here). Both have `protocol-id=0` (AnyConnect).
- Import is possible. It will copy only fields that are not secret. The `password`, `token-str` and key fields will be imported only after the user explicitly agrees (requirement §7).

## 3. Network state at inspection time (verified)

| Interface | ifIndex | GUID | Role |
|---|---|---|---|
| Wi-Fi 3 (Intel AX211) | 9 | `{5DE3DE7B-...}` | **Physical uplink.** 192.168.10.120/24, default gateway 192.168.10.1, DNS 8.8.8.8 |
| Ethernet (TAP-Windows Adapter V9) | 26 | `{FCD9C2B9-...}` | **An active OpenConnect-GUI tunnel.** A private /22 address, DNS 8.8.8.8 and 9.9.9.9 |
| Local Area Connection (TAP for OpenVPN Connect) | 15 | `{B4D7B64F-...}` | Second TAP adapter, disconnected |
| OpenVPN Connect DCO Adapter | 25 | — | Disconnected |
| vEthernet (Default Switch) | 23 | — | Hyper-V NAT, 172.19.32.0/20 |

- IPv4 default route: `0.0.0.0/0 → 192.168.10.1` on Wi-Fi 3, metric 1. **There is only one default route**, so the current VPN is a split tunnel.
- Routes the current VPN pushed: two private /22 and /24 networks via the tunnel gateway on ifIndex 26.
- The host route to the VPN server is `<VPN server IP>/32 → 192.168.10.1` on Wi-Fi, so the tunnel's own traffic is kept off the tunnel.
- **No NRPT rules exist.** No Windows built-in (RAS) VPN connections exist.
- **IPv6:** no global IPv6 addresses and no `::/0` route. IPv6 leak behaviour **cannot be tested end to end on this network**. It can only be checked by verifying that blocking rules are in place.
- Drivers: TAP-Windows V9 9.0.0.21 (2016) and TAP-Windows V9 for OpenVPN Connect 9.27.0.0. **Wintun is not installed** (no `wintun.sys`, no driver package).
- Firewall: on for all profiles. The default actions are left to policy.

### 3.1 Conflict found in the real environment
The physical Wi-Fi LAN is **192.168.10.0/24**. The requirements' example VPN A uses **192.168.10.0/24** too. On this machine that example would **overlap the physical LAN**. The conflict detector must reject that example by default, and the test bed must use other subnets (10.210.0.0/24 and 10.220.0.0/24, as §17 proposes).

## 4. Verified capabilities, so far
- The machine can be inspected, and its routing, DNS and NRPT state can be read without elevation.
- The OpenConnect-GUI profile format is known and can be parsed.
- Docker and WSL2 are available, so an isolated **ocserv** test bed can be built locally.
- pktmon is available to capture packets as evidence.

## 5. Unverified, still to demonstrate
| Claim | Why it is unverified | Needs |
|---|---|---|
| Two OpenConnect sessions can run at once, each with its own adapter | The installed build has no CLI and is single-instance | OpenConnect 9.x x64 CLI, plus admin rights |
| OpenConnect 9.x `--interface <name>` creates a separately named Wintun adapter for each session | Not tested here | Same as above |
| `--script` with a custom handler stops OpenConnect from touching the default route and DNS | Documented upstream, not tested here | Same as above |
| The custom handler can install routes per interface with the IP Helper API (`CreateIpForwardEntry2` with `InterfaceLuid`) | Not tested here | Admin rights |
| NRPT rules per namespace send queries to each tunnel's DNS server | Not tested here | Admin rights and a test DNS server |
| WFP filters in user mode can block protected prefixes when a tunnel is down | Not tested here | Admin rights |

## 6. Technical limitations (known by design)
- Windows routes by destination IP. Two VPNs that serve the **same** IP cannot be told apart by hostname at the routing layer. Such configurations will be rejected (§11).
- Domain-based routing only works for applications that resolve names through the Windows DNS client. Browsers using DNS-over-HTTPS, apps with their own resolver, and hard-coded IPs bypass it. This will be documented, not hidden.
- When server-side policy pushes a full tunnel, the user may choose not to install the `0.0.0.0/0` route locally. A server can still drop traffic it does not expect. Server restrictions will not be bypassed.

## 7. Recommended approach (draft, to be confirmed by the proof of concept)
1. **Engine:** OpenConnect **9.x x64 CLI**, one process per profile. It will be installed side by side in the application's own folder and will **not** replace OpenConnect-GUI. Each session gets `--interface MultiVPN-<name>` (Wintun) and `--script` pointing to our own handler.
   - Credentials are sent over stdin with `--passwd-on-stdin`, never as command-line arguments.
   - The server certificate is pinned with `--servercert`.
2. **Network configuration:** OpenConnect's environment variables are passed to the service through a small handler that only relays them. All routes, addresses and DNS settings are applied by the Windows service through the IP Helper API, using the interface LUID and GUID, never `route.exe` or `netsh` strings.
3. **DNS:** NRPT rules per namespace, named `MultiVPN:` so they can be tracked, pointing to each tunnel's DNS servers. A local DNS-observing component will be evaluated for routing domains to destination IPs.
4. **Leak protection:** a user-mode WFP provider and sublayer. Persistent block filters for protected prefixes are allowed only through the owning tunnel's LUID.
5. **libopenconnect directly instead of the CLI:** not chosen for now. The only build present is 32-bit 7.08, so a 64-bit build would have to be produced, and an in-process native crash would take down the service. The CLI isolates each session in its own process. This decision will be revisited if handling authentication forms (SAML or multi-step) needs it.

## 7a. Stack decision (2026-12-03)
The user chose **Rust** instead of the C#/.NET stack the requirements list as preferred (§5).
- Toolchain: Rust 1.100.1 stable, `x86_64-pc-windows-gnu`, installed for the current user only with `rustup-init --profile minimal --no-modify-path`. Its self-contained MinGW linker avoids the 5 GB system-wide Visual Studio Build Tools install. Downloaded over HTTPS from static.rust-lang.org. The GNU-host `rustup-init.exe` is **not** Authenticode-signed.
- Planned crates: `windows` (IP Helper, WFP, named pipes, Credential Manager), `windows-service`, `serde`, `tracing`, and a native GUI toolkit (Slint or egui; no WebView).

## 7b. Downloaded dependencies (provenance)
| File | Source | SHA-256 | Signed |
|---|---|---|---|
| `oc-v9.21.zip` (CI artifact) | `gitlab.com/openconnect/openconnect/-/jobs/artifacts/v9.21/download?job=MinGW64/GnuTLS` | `4E314F8C37C42995F87D530CE59497C6BCFD94E8DBC0A267D971CC6112294736` | n/a |
| `openconnect-installer-MinGW64-GnuTLS-v9.21.exe` (inside the zip) | same | `6EE9E8EB9BC59EF70BB0717DF7F99703F8A2CCD11D8E45D58A61F9A2E6EF7D00` | **No** (CI build) |
| `7z-x64.msi` (only to unpack the NSIS installer without running it) | 7-zip.org | `C388D0444871CA11B21237001AF158CFDDAD7E137851795E5B65CEE69B518495` | No |

- OpenConnect v9.21 (tag dated 2026-06-16) is the newest release tag. According to its `Makefile.am`, the installer bundles `wintun.dll` 0.14.1 (expected zip SHA-256 `07c25618…ef51`). The DLL is validly signed by WireGuard LLC and identical to the wintun.net 0.14.1 build.
- The installer script (`openconnect.nsi.in`, read at tag v9.21) writes only to `$INSTDIR`, the Start Menu and the Desktop. It installs no drivers and no services.
- Unpacking the installer (7-Zip, without running it) and running `openconnect.exe` were first blocked by the tool safety policy and later approved by the user (see §8).

## 8. Blockers that need user approval
1. ~~Install the .NET 10 SDK.~~ Replaced by Rust, now installed.
2. ~~Run the downloaded OpenConnect 9.21 build.~~ Approved by the user on 2026-12-03 ("do the rest of the work then"). `wintun.dll` is signed by WireGuard LLC and byte-identical to wintun.net's 0.14.1 build; `openconnect.exe` and its DLLs are unsigned CI builds (hashes in `third_party/licenses/ENGINE-NOTICE.md`).
3. ~~Administrator rights.~~ Used for the tests on 2026-12-03.
4. ~~VPN servers for the real test.~~ Local Docker ocserv test bed (`testbed/`).
5. The user's own OpenConnect-GUI session must not be disturbed. MultiVPN never touches its adapter or routes. During the 2026-12-03 test that session dropped once at 19:02:44 when Wi-Fi reconnected; the same Wi-Fi reconnect pattern appears four times earlier that day before MultiVPN ran, and the service log shows no change to that adapter, so it is most likely unrelated (not proven).

## 9. Progress and feature status

Status as of 2026-12-04. "Verified" means tested on this machine; see TEST_RESULTS.md for the evidence.

| Area | Status |
|---|---|
| Rule parsing, precedence, conflicts, route planning, DNS route cache, state machine, secrets/redaction, IPC validation | Implemented and verified (unit tests) |
| Windows service: SCM service and console mode, secured named pipe, crash cleanup of routes/NRPT/adapters | Implemented and verified (console mode end to end; installed-service run in TEST_RESULTS.md) |
| OpenConnect 9.21 CLI integration: one process per profile, own Wintun adapter, password over stdin, hook through a token-protected pipe | Implemented and verified |
| Two simultaneous tunnels | Implemented and verified (Docker ocserv × 2) |
| Routing through IP Helper by interface LUID (rule CIDRs, server split routes, DNS server /32s, exclusions and gateway pinned to the physical route) | Implemented and verified for IPv4; IPv6 not applied |
| NRPT rules per profile + local resolver (127.77.0.53) that installs /32 routes before answering | Implemented and verified |
| WFP leak protection (block profile prefixes except through its tunnel; block while down) | Implemented and verified for IPv4 |
| Reconnect with backoff; auth failures not retried; clean Ctrl+C logout | Implemented and verified |
| GUI: connect/disconnect, sign-in dialog, Credential Manager, profile sync, tray | Implemented and verified through UI Automation |
| OTP / multi-step forms | Implemented for OpenConnect profiles ("Password + one-time code"); not tested against a real gateway |
| SAML sign-in | Not implemented (refused with a clear message) |
| Other OpenConnect protocols, client certificates, DTLS | Implemented as options, **not verified** |
| Installer: app, service (LocalSystem, auto start, restart on failure), OpenConnect engine, license texts | Implemented; install/uninstall result in TEST_RESULTS.md |
| Code signing | Not done (no certificate) |
