# Test results

Only results that were actually observed are listed. Mock and unit tests are labelled as such and are not counted as VPN tests.

## Environment

- Windows 11 Pro 10.0.26300, Wi-Fi as the only physical connection (default route via 192.168.10.1).
- Two ocserv servers in Docker (`testbed/`), reached through 127.0.0.1:4431 (Lab A) and 127.0.0.1:4432 (Lab B), AnyConnect protocol over TLS, username + password.
  - Lab A: route 10.210.0.0/24, site 10.210.0.10, DNS 10.210.0.53 (`abc.example.com` → 172.30.1.10, `*.example.com` → 10.210.0.10).
  - Lab B: route 10.220.0.0/24, site 10.220.0.10, DNS 10.220.0.53 (`portal.example2.com` → 172.30.2.10).
- OpenConnect 9.21 (bundled engine), MultiVPN service in console mode from an elevated shell.

## Unit and UI tests (no VPN)

`cargo test --workspace` on 2026-12-04 (during `build.ps1` for 0.1.3): 112 tests pass (core 61; desktop 23, including egui UI tests and a real Credential Manager round trip; service 14; contracts and security 7 each).

## End-to-end: two tunnels (`testbed/e2e.ps1`), 2026-12-03

Result: **35 checks, 0 failed.**

| Group | Checks |
|---|---|
| Setup | service answers; certificate pins read from both servers; profiles saved |
| Two tunnels at once | Lab A connected (10.211.0.50/24); Lab B connected (10.221.0.106/24); leak protection active on both |
| Routing | 10.210.0.10 via `MultiVPN-lab-a` and HTTP works; 10.220.0.10 via `MultiVPN-lab-b` and HTTP works; before any lookup 172.30.1.10 goes via Wi-Fi; `abc.example.com` resolved by Lab A's DNS to 172.30.1.10 and a /32 route on `MultiVPN-lab-a` exists after the lookup; HTTP by name works; `*.example.com` → A; `*.example2.com` → B with a /32 on `MultiVPN-lab-b`; no AAAA answers for VPN names; 8.8.8.8 stays on Wi-Fi; exactly one default route |
| Drop of A (OpenConnect killed) | A traffic blocked, not leaked to Wi-Fi; A names not answered by public DNS; B unaffected; A reconnected automatically; HTTP through A works again |
| Clean disconnect | A disconnected by Ctrl+C logout (exit code 0, no forced kill); no leftover adapter; A routes and NRPT rule removed; B still working; B disconnected; no MultiVPN NRPT rules or adapters left |
| Wrong password | fails with "sign-in failed: check the username and password", no retry loop |

The first run of the same script found one failure ("HTTP through A again" after the reconnect: DNS-learned routes were dropped while reconnecting). That was fixed (routes for learned names are kept and re-installed after a reconnect) and the full run above passed afterwards.

Service stop (console mode, "stop" file): log line `stopped; all MultiVPN routes, DNS rules and filters removed`.

## GUI through UI Automation, 2026-12-03

Real `MultiVpnManager.exe` (debug build) with a scratch `%APPDATA%`, against the running service:

| Check | Result |
|---|---|
| Dashboard shows a Connect button per profile once the service is found | PASS |
| Connect opens "Sign in to Lab A"; password typed, Remember ticked, Connect | PASS: Lab A Connected 10.211.0.50/24, HTTP to `abc.example.com` through A works |
| Password saved only in Credential Manager (`MultiVPN/lab-a`); profile stores only the reference; password not in any app file or the service log | PASS |
| Disconnect, then Connect again uses the saved password without a dialog | PASS |
| A saved password the server rejects: one failed attempt, then the saved entry and the reference are removed | PASS (after fixing UTF-16 credential decoding) |

## Installer

- 0.1.3 MSI builds (6.5 MB, SHA-256 `BFEED1F25D9D9F52823B1CC08A8AC3FA1029F89AC35B2F5E5A24ECD2FCDE1B0E`). Both executables import only Windows system DLLs; the 16 engine files are staged after checking the hashes of `openconnect.exe` and `wintun.dll`.
- **Install / upgrade / uninstall of 0.1.3 has not been run yet.** It needs an elevated shell; the UAC prompt for it was cancelled on 2026-12-04. To run it (Docker test bed up):

  ```powershell
  # elevated PowerShell
  .\testbed\install-test.ps1 -Msi .\dist\TunSplit-<version>-x64.msi -Reinstall
  ```

  It checks the service (running, automatic, LocalSystem, restart on failure), the installed files, runs `e2e.ps1` against the installed service, checks the untrusted-certificate message, uninstalls, checks that no service, folder, NRPT rule, adapter or route is left, and reinstalls. Results go to `testbed\install-test-result.txt`.

## Not tested

Production VPN gateways, protocols other than AnyConnect/ocserv, client certificates, DTLS, IPv6, OTP/SAML (not supported), multi-hour sessions, sleep/resume and network changes during a session.
