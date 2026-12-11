# Known limitations (0.1.x)

This is a preview. Everything below is either untested or not supported yet. Read it before relying on TunSplit for real work.

## What has and has not been tested

- **Tested:** two simultaneous tunnels against two local ocserv 1.x servers (Docker test bed) with the AnyConnect protocol, username + password sign-in, IPv4 tunnels, on one Windows 11 machine. See [TEST_RESULTS.md](docs/TEST_RESULTS.md).
- **Not tested:** any production VPN (Cisco ASA, Fortinet, Palo Alto, Pulse/Ivanti, F5, …), the other OpenConnect protocols, client-certificate sign-in, DTLS (the test profiles use TLS only), server-pushed split-include lists from a real gateway, and long-running sessions (hours or days).

## Sign-in

- Supported: username + password (optionally saved in Windows Credential Manager), and client certificate files.
- One-time codes (sign-in method "Password + one-time code"): after the password, the app shows each further question the server asks, such as a FortiToken code, a code sent by email or SMS, or a RADIUS challenge. FortiToken push works by leaving the code empty. **Not yet tested against a real gateway**, and not available for OpenVPN profiles.
- **Not supported:** browser (SAML) sign-in, and certificates from the Windows certificate store (the service runs as SYSTEM; use a .p12/.pfx file). Profiles set to SAML refuse to connect with a clear message.
- Fortinet: see [docs/FORTINET_SUPPORT.md](docs/FORTINET_SUPPORT.md) for every FortiClient setting and its status.
- A saved password that the server rejects is deleted automatically and the next Connect asks again.

## Routing and DNS

- **IPv4 only.** IPv6 rules are saved but not applied, IPv6 tunnel addresses are not configured, and leak protection filters IPv4 only. For names routed to a VPN, the service's resolver returns no IPv6 (AAAA/HTTPS/SVCB) answers so applications use IPv4.
- Hostname and wildcard rules work only for programs that resolve names through the Windows DNS client. Browsers with "secure DNS" (DNS-over-HTTPS) turned on, programs with their own resolver, and connections to hard-coded IPs bypass them. Use CIDR/IP rules for those.
- Each DNS answer for a VPN name becomes a /32 route through that VPN for the answer's lifetime (clamped). If two VPNs return the same IP for different names, Windows cannot tell the traffic apart; such conflicts are flagged and the first owner keeps the route.
- Two VPNs that use the same private network (for example both 10.0.0.0/16) cannot both be routed; the conflict checker reports this.
- Server-pushed routes that overlap your local network or another profile are not installed.

## Leak protection

- Leak protection (WFP filters) is active only while the service runs. Stopping the service removes all MultiVPN routes, DNS rules and filters, so nothing is blocked any more.
- A profile with the "Block its traffic" fallback blocks its destinations while its tunnel is down or reconnecting; "Use normal connection" lets them go out directly.

## Engine and system

- The bundled OpenConnect 9.21 is an official CI build from the OpenConnect project that is **not code-signed**. TunSplit itself and its installer are not signed either, so SmartScreen may warn.
- Each tunnel uses a Wintun adapter named `MultiVPN-<profile id>`. Wintun installs its driver the first time a tunnel opens; uninstalling TunSplit does not remove that driver (other software may share it).
- The service runs OpenConnect's connect/disconnect hook through Windows Script Host (`cscript.exe`). If Windows Script Host is disabled by policy, connections fail.
- If OpenConnect is killed, its adapter can stay behind as a hidden device; the service removes such leftovers before the next connect and at start-up.
- The service keeps one shared profile list. If several Windows users run the app on the same PC, the most recent app to sync wins.

## OpenVPN profiles

- New in 0.1.11 and **not yet tested against a live server**. Import, the safety checks on the .ovpn file and the generated OpenVPN settings are covered by tests, and the bundled OpenVPN 2.6.23 was checked to accept those settings.
- Only `dev tun` profiles with certificates and keys embedded in the file are accepted. Options that run programs, load plugins or read other files (`up`, `plugin`, `script-security`, file paths for `ca`/`cert`/`key`, …) are refused, because the service runs OpenVPN as SYSTEM. `<connection>` blocks, `static-challenge` (one-time codes) and Windows certificate-store keys (`cryptoapicert`) are not supported.
- OpenVPN runs with data-channel offload (ovpn-dco). Profiles that need compression or `fragment` cannot use it and fail to connect.
- The server's `redirect-gateway` and `block-outside-dns` are ignored: TunSplit's routing mode and rules decide. Use *Full tunnel* if all traffic should go through the VPN.
- Each OpenVPN profile has a permanent adapter `MultiVPN-<id>`; deleting the profile removes it. Uninstalling TunSplit leaves these adapters and the ovpn-dco driver (shared with OpenVPN Connect) in place.
- Do not connect the same profile in OpenVPN Connect and TunSplit at once: the server may drop one of them.

## Other

- OpenConnect-GUI import copies non-secret settings only (name, server, protocol, certificate pin, DTLS). Passwords, tokens and keys are deliberately not read.
- The UI is English only.
