# Fortinet (FortiGate SSL VPN) support

TunSplit connects to a FortiGate itself, with its bundled OpenConnect 9.21 (`--protocol=fortinet`). FortiClient is not needed and not used.

This page compares each FortiClient SSL VPN setting with TunSplit. Sources: the FortiClient 7.4 XML reference (`<sslvpn>` connections and options), the OpenConnect manual and Fortinet page, the OpenConnect 9.12 `fortinet.c` and `main.c` source, and the strings in the bundled `libopenconnect-5.dll` (9.21).

**Status: not yet tested against a real FortiGate.** Everything marked *Supported* is built and covered by automated tests, but no one has connected it to a production gateway yet. OpenConnect itself calls its Fortinet support experimental.

## Connection

| FortiClient setting | TunSplit | Notes |
|---|---|---|
| Remote gateway (host or IP) | **Supported** | Profile → General → Server. |
| Custom port (e.g. 10443) | **Supported** | `vpn.example.com:10443`, or Advanced → Port. |
| Redundant gateways (`redundant_sort_method` = configured order) | **Supported** | General → Backup gateways. Tried in order when a gateway cannot be reached; reconnects go back to the gateway that worked. Ordering by ping or round-trip time is not offered. |
| Realm (`https://gateway/<realm>`) | **Supported** | Authentication → Realm. Sent as the login URL path (`--usergroup`). |
| DTLS (`preferred_dtls_tunnel`) | **Supported** | Advanced → Transport. OpenConnect tries DTLS and falls back to TLS. |
| MTU | **Supported** | Advanced → MTU. |
| Auto-connect when TunSplit starts | **Supported** | General → Options. |
| Always up / reconnect after a drop (`keep_running`, always-up) | **Supported** | Advanced → Reconnect. FortiGates before FortiOS 6.2.1 cannot resume a session, so each reconnect signs in again; with one-time codes TunSplit asks for a new code. |
| Server certificate check (`warn_invalid_server_certificate`, `disallow_invalid_server_certificate`) | **Supported** | Windows trust store, a custom CA, or a pinned key. An untrusted certificate is offered for pinning; validation is never turned off. |
| Split tunnel pushed by the FortiGate | **Supported** | Advanced → Routes from the server ("use" or "only my rules"). TunSplit's own rules decide what else uses the tunnel. |
| DNS servers pushed by the FortiGate | **Supported** | Used for the profile's domains only (NRPT), or override them on the DNS tab. |
| DNS suffix / split DNS domains pushed by the FortiGate | **By design not used** | TunSplit sends a domain to a VPN only when one of the profile's rules names it. Add the domains as rules. |
| `no_dns_registration` | **Always on** | Tunnel addresses are never registered in DNS. |
| Dual stack / IPv6 tunnel (`dual_stack`, `block_ipv6`) | **Not supported** | TunSplit is IPv4-only (see KNOWN_LIMITATIONS.md). |
| Full tunnel (server-pushed default route) | **Supported** | General → Routing mode → Full tunnel (one profile at a time). |

## Sign-in

| FortiClient method | TunSplit | Notes |
|---|---|---|
| Username + password, "save password", "prompt for username" | **Supported** | Passwords are kept in Windows Credential Manager, never in the profile file. |
| FortiToken (hardware or mobile code) | **Supported** | Sign-in method "Password + one-time code". After the password, the app asks for the code the FortiGate requests. |
| FortiToken Mobile push | **Supported** | Same method: leave the code empty and approve the notification on the phone (OpenConnect then sends `ftmpush=1`). |
| Email or SMS one-time code | **Supported** | Same method. The FortiGate's message ("code sent to …") is shown with the question; TunSplit waits up to 5 minutes for the answer. |
| RADIUS / LDAP challenge (second question) | **Supported** | Same method: any question asked after the password is shown. |
| Wrong password, "Invalid credentials; try again" | **Supported** | With "Password + one-time code" the app asks again; with plain password the attempt fails and a saved password is removed. |
| Client certificate from a file (PKCS#12 / PEM) | **Supported** | Certificates tab. |
| Client certificate from the Windows certificate store, certificate matching rules | **Not supported** | OpenConnect runs in the TunSplit service as SYSTEM, so it cannot open the signed-in user's certificate store. Export the certificate to a .p12/.pfx file. |
| Encrypted client key with a passphrase | **Not supported yet** | The passphrase would need the same question relay; use a key without a passphrase or a PKCS#12 file it can open. |
| SAML single sign-on (`sso_enabled`, `use_external_browser`), Azure AD auto-login | **Not possible with the bundled engine** | OpenConnect 9.21 has no SAML support for Fortinet (`fortinet.c` contains no SAML code). It would need a built-in browser window that captures the FortiGate's `SVPNCOOKIE`. |

## FortiClient-only features (cannot be provided)

| Feature | Why |
|---|---|
| Host check / endpoint posture, EMS management, ZTNA tags, telemetry | They need FortiClient's agent and FortiClient EMS. A FortiGate that requires them refuses other clients. |
| IPsec VPN | TunSplit connects with OpenConnect, which speaks Fortinet's SSL VPN only. |
| `on_connect` / `on_disconnect` scripts | Deliberately refused: the service runs as SYSTEM and never runs user-supplied commands. |
| SSL VPN before Windows logon (`machine`, prelogon), single-user mode | TunSplit connects after sign-in, from the app. |
| Web mode (portal in a browser) | Not a tunnel; use a browser. |
| FortiGate v2 wire protocol (non-PPP) | Not implemented in OpenConnect. |

## Server side

Some FortiOS 7.6 releases remove SSL VPN tunnel mode in favour of IPsec on some models. Check the gateway before relying on TunSplit for a FortiGate: TunSplit needs **SSL VPN tunnel mode**.

## Testing checklist for a real FortiGate

1. Profile with protocol *Fortinet FortiGate SSL VPN*, server and port, username, rules. Connect with password only.
2. If the gateway uses a realm, set it and connect again.
3. With FortiToken: method "Password + one-time code"; connect, enter a code; then connect again with an empty code and approve the push.
4. With email or SMS codes: check that the message and the 5-minute wait are enough.
5. Add a wrong backup gateway first, the real one second, and check the failover in the log (Diagnostics).
6. Pull the network cable for a minute and check the reconnect (a new code is asked when the gateway needs one).
