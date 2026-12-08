# Project: MultiVPN Manager — Windows Multi-VPN and Intelligent Split Tunneling Application

## 1. Role and objective

Act as a senior Windows systems engineer, network engineer, cybersecurity engineer, software architect, desktop application developer, and QA automation engineer.

Design, develop, build, install, and test a production-quality Windows desktop application named **MultiVPN Manager**.

The application must allow users to establish and maintain multiple simultaneous VPN connections using OpenConnect-compatible VPN servers while intelligently routing network traffic through designated VPN tunnels based on user-defined domain names, IP addresses, and network ranges.

Do not simply generate a prototype, mock interface, or architectural document. Implement a genuinely functional application with a real networking engine.

## 2. Existing environment

- Operating system: Windows 11, x64.
- OpenConnect GUI is already installed on the machine.
- The user currently switches between multiple VPN profiles manually.
- Multiple external private networks need to be accessed simultaneously.
- Ordinary internet traffic must continue through the existing Wi-Fi or Ethernet connection.
- The application must operate at the Windows networking level, not exclusively through a browser extension or browser proxy.

Inspect the actual development environment before making assumptions about installed dependencies.

## 3. Core use case

The user creates multiple VPN profiles.

Example:

VPN A:
- Server: vpn.example.com
- Domains: abc.example.com, *.example.com
- Network: 192.168.10.0/24

VPN B:
- Server: vpn.example2.com
- Domains: xyz.example2.com, *.example2.com
- Network: 10.20.0.0/16

Expected behavior:

- Traffic to abc.example.com uses VPN A.
- Traffic to xyz.example2.com uses VPN B.
- Traffic to 192.168.10.50 uses VPN A.
- Traffic to 10.20.5.10 uses VPN B.
- Unmatched traffic uses the normal Windows network.
- Both VPN connections remain active simultaneously.
- Connecting or disconnecting one VPN must not interrupt another VPN.
- No manual VPN switching is required.
- Applications such as browsers, SSH clients, RDP clients, database clients, API clients, and development tools should benefit from system-level routing where technically supported.

## 4. Mandatory feasibility investigation

Before developing the full application, perform an actual technical investigation on the Windows machine.

Inspect:

- Windows version and architecture.
- Administrator privilege availability.
- Installed OpenConnect GUI version.
- OpenConnect executable and library availability.
- Supported OpenConnect CLI arguments.
- Installed Wintun and TAP drivers.
- Available virtual and physical network adapters.
- Current IPv4 and IPv6 routing tables.
- Interface identifiers, metrics, and gateway information.
- Current DNS settings.
- Existing NRPT rules.
- Existing firewall and VPN configurations.
- Installed .NET SDKs and build tools.

Determine whether the installed OpenConnect version supports independent tunnel interface selection.

Verify whether multiple OpenConnect processes can operate simultaneously with distinct virtual adapters.

Investigate the behavior of OpenConnect's Windows network configuration scripts, particularly when connecting, reconnecting, and disconnecting.

Investigate whether using libopenconnect directly would offer better authentication and lifecycle control than CLI process management.

Use official documentation and inspect actual source code where documentation is insufficient.

Reference documentation:

- https://www.infradead.org/openconnect/manual.html
- https://www.infradead.org/openconnect/building.html
- https://www.infradead.org/openconnect/vpnc-script.html
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/vpn/vpn-name-resolution
- https://learn.microsoft.com/en-us/windows/win32/iphlp/ip-helper-start-page
- https://learn.microsoft.com/en-us/windows/win32/fwp/windows-filtering-platform-start-page

Create `FEASIBILITY_REPORT.md` containing:

- Verified capabilities.
- Unverified assumptions.
- Actual experimental results.
- Technical limitations.
- Required privileges.
- Dependency availability.
- Compatibility risks.
- Recommended implementation approach.

Do not claim that simultaneous connections are supported on this machine until demonstrated.

If the installed OpenConnect binary is unsuitable, investigate a maintained compatible build or official source compilation.

Do not modify existing VPN configurations or remove existing VPN software.

## 5. Technology stack

Preferred implementation:

- C#.
- .NET 10 LTS.
- WPF.
- MVVM architecture.
- CommunityToolkit.Mvvm.
- .NET Worker Service running as a Windows Service.
- OpenConnect CLI or libopenconnect, depending on feasibility results.
- Wintun as the preferred tunnel driver where supported.
- TAP-Windows compatibility where necessary.
- Windows IP Helper API for routing.
- Windows Filtering Platform for traffic enforcement where necessary.
- Windows DNS Client and NRPT APIs.
- Secure Named Pipes for IPC.
- JSON-based configuration storage.
- Windows Credential Manager or DPAPI for secrets.
- Serilog for structured logging.
- xUnit for automated testing.
- WiX Toolset or an equivalent maintained Windows installer solution.

Avoid Electron, embedded Chromium, unnecessary runtimes, and excessive background memory consumption.

Prefer managed C# implementation. Use native C or C++ components only when genuinely required by Windows networking APIs.

Do not develop a custom VPN encryption protocol.

## 6. Application architecture

Separate the application into the following projects:

```text
MultiVpnManager/
├── src/
│   ├── MultiVpn.Desktop/
│   ├── MultiVpn.Service/
│   ├── MultiVpn.Core/
│   ├── MultiVpn.OpenConnect/
│   ├── MultiVpn.Networking/
│   ├── MultiVpn.Routing/
│   ├── MultiVpn.Dns/
│   ├── MultiVpn.Security/
│   └── MultiVpn.Contracts/
├── tests/
│   ├── MultiVpn.UnitTests/
│   ├── MultiVpn.IntegrationTests/
│   └── MultiVpn.NetworkTests/
├── scripts/
├── installer/
├── docs/
└── README.md
```

Responsibilities:

Desktop:
- Profile management.
- Authentication prompts.
- Connection controls.
- Routing configuration.
- Monitoring and diagnostics.

Windows Service:
- VPN session management.
- Privileged network operations.
- Routing reconciliation.
- DNS configuration.
- Connection monitoring.
- Recovery and cleanup.

Core:
- Domain models.
- Interfaces.
- Business rules.
- Validation.
- Connection state management.

Networking:
- Interface discovery.
- Routing table management.
- Adapter management.
- Gateway discovery.
- Network change monitoring.

Keep the GUI unprivileged where possible. Perform operations requiring elevated privileges through the authenticated Windows Service.

## 7. VPN profile management

Support creating, editing, duplicating, importing, exporting, and deleting VPN profiles.

Each profile should support:

- Unique identifier.
- Display name.
- VPN server hostname or URL.
- VPN server port.
- VPN protocol.
- Username.
- Password or secure credential reference.
- Authentication group.
- Client certificate.
- Trusted CA certificate.
- Certificate validation settings.
- MFA and OTP authentication.
- SAML or browser-based authentication where supported.
- Custom user agent where required.
- MTU configuration.
- DTLS configuration.
- Reconnection settings.
- Automatic connection preference.
- DNS server overrides.
- Routing rules.
- Connection timeout.
- Logging preferences.

Support Cisco AnyConnect-compatible VPNs as the initial priority.

Support additional OpenConnect-compatible protocols only after verifying compatibility with the selected engine.

Allow importing existing OpenConnect GUI profiles where technically possible. Inspect their actual format instead of assuming a configuration schema.

Do not import or decrypt stored credentials without explicit user authorization.

Exported profiles must exclude secrets by default.

## 8. Multiple simultaneous VPN connections

Implement an independent VPN session for every connected profile.

Each session must have:

- Its own VPN process or library session.
- A unique virtual network adapter.
- Independent authentication state.
- Independent connection state.
- Independent DNS configuration.
- Independent routing configuration.
- Independent logs.
- Independent reconnection lifecycle.
- A cancellation mechanism.

Use unique adapter names, such as:

```text
MultiVPN-Office
MultiVPN-Client
MultiVPN-Development
```

Track interfaces using stable adapter identifiers rather than relying exclusively on interface indexes, which may change.

Implement these connection states:

- Disconnected.
- Authenticating.
- Connecting.
- ConfiguringNetwork.
- Connected.
- Reconnecting.
- Disconnecting.
- Failed.

Support:

- Connect individual profile.
- Disconnect individual profile.
- Connect all enabled profiles.
- Disconnect all profiles.
- Reconnect individual profile.
- Configurable automatic reconnect with exponential backoff.
- Concurrent connection operations with appropriate synchronization.

Never terminate unrelated OpenConnect processes or VPN sessions.

Do not report a VPN as connected merely because its process is running. Confirm tunnel establishment, network configuration, and applicable connectivity checks.

## 9. Destination-based routing engine

Implement the following routing rule types:

- Exact hostname.
- Wildcard domain.
- IPv4 address.
- IPv6 address where supported.
- IPv4 CIDR range.
- IPv6 CIDR range where supported.
- Optional network exclusion rules.

Example configuration:

```json
{
  "defaultConnection": "direct",
  "profiles": [
    {
      "id": "office-vpn",
      "name": "Office VPN",
      "server": "vpn.example.com",
      "protocol": "anyconnect",
      "routingMode": "split",
      "autoConnect": false,
      "rules": [
        {
          "type": "domain",
          "value": "abc.example.com"
        },
        {
          "type": "wildcard",
          "value": "*.example.com"
        },
        {
          "type": "cidr",
          "value": "192.168.10.0/24"
        }
      ]
    },
    {
      "id": "client-vpn",
      "name": "Client VPN",
      "server": "vpn.example2.com",
      "protocol": "anyconnect",
      "routingMode": "split",
      "autoConnect": false,
      "rules": [
        {
          "type": "wildcard",
          "value": "*.example2.com"
        },
        {
          "type": "cidr",
          "value": "10.20.0.0/16"
        }
      ]
    }
  ]
}
```

Routing requirements:

- Preserve the original Windows default route for unmatched traffic.
- Prevent unwanted VPN default route installation where server policy permits.
- Assign each destination network to its corresponding tunnel interface.
- Preserve access to the VPN servers through the intended underlying physical network.
- Prevent VPN tunnel transport connections from being routed recursively into VPN tunnels.
- Recalculate routes when interface indexes or gateways change.
- Apply changes without requiring a Windows restart.
- Track all application-owned routes.
- Remove only routes created by this application.
- Avoid persistent route changes unless explicitly required.
- Never globally reset the Windows routing table.

For server-pushed routes, distinguish between routes required for tunnel operation, routes allowed by user policy, and routes prohibited by server policy.

Do not bypass server-enforced security restrictions.

Implement deterministic rule precedence, conflict detection, and a routing policy preview before applying changes.

Use Windows longest-prefix matching correctly. Do not assume route metrics can override a more specific route.

## 10. Domain-based DNS and routing

Implement reliable domain-based split tunneling.

Important: Windows IP routing tables operate on IP addresses and prefixes, not domain names.

Therefore, implement a DNS-aware routing mechanism.

The DNS policy engine must:

- Associate domain namespaces with VPN profiles.
- Resolve private domains using DNS servers assigned to the designated VPN.
- Route DNS queries through the correct tunnel.
- Preserve normal DNS behavior for unmatched domains.
- Support exact hostname and wildcard domain matching.
- Handle CNAME chains.
- Handle multiple A and AAAA records.
- Track DNS TTL values.
- Refresh dynamic IP mappings.
- Manage destination routes when DNS answers change.
- Handle negative DNS responses and cache expiration.
- Avoid leaking private DNS queries to public resolvers.

Investigate using:

1. Windows NRPT for namespace-specific DNS policies.
2. A local DNS policy resolver where NRPT alone is insufficient.
3. Interface-bound upstream DNS queries.
4. Windows Filtering Platform for enforcement where appropriate.

For wildcard domains, do not attempt to resolve the wildcard string itself. Discover concrete hostnames through supported DNS resolution paths.

Ensure required routes are installed before returning DNS answers when using a local DNS resolver.

Investigate and document compatibility with:

- Browser DNS-over-HTTPS.
- DNS-over-TLS.
- Applications implementing their own DNS resolver.
- Cached DNS results.
- Hardcoded IP addresses.
- IPv6.
- HTTP/3 and QUIC.
- Windows DNS caching.

Do not claim universal domain-based routing when a traffic flow's original hostname cannot be determined.

Do not perform TLS interception or install an interception root certificate.

If necessary, provide an optional clearly documented hostname-aware proxy mode for compatible applications. It must not be misrepresented as universal system-level routing.

## 11. Overlapping networks and routing conflicts

Detect situations such as:

- Two VPN profiles advertising the same private subnet.
- Two profiles specifying the same destination IP.
- A VPN network overlapping the physical LAN.
- Different domains resolving to the same destination IP.
- Conflicting DNS namespaces.
- VPN DNS servers sharing the same private address.

Ordinary Windows routing cannot reliably distinguish two destinations with identical IP addresses based solely on their original domain names.

For the initial implementation:

- Detect conflicting routes before activation.
- Reject ambiguous configurations by default.
- Display a clear explanation.
- Allow explicit ownership or priority selection where this produces deterministic behavior.

For advanced implementation, investigate:

- Interface-bound sockets.
- Windows Filtering Platform flow classification and connection redirection.
- Per-application proxies.
- Isolated network environments.
- Explicit destination mappings.

Only implement an advanced solution if it is technically verified and tested.

Do not silently route traffic through the wrong VPN.

## 12. Traffic leak prevention

Implement per-profile traffic protection.

If VPN A disconnects:

- Destinations assigned to VPN A must not automatically fall back to the physical network.
- VPN B must remain operational.
- Unmatched traffic must remain operational.

Investigate WFP-based enforcement using supported Windows APIs.

Use user-mode WFP facilities where sufficient. Introduce a kernel-mode driver only if essential, with a documented signing and distribution strategy.

Provide configurable behavior:

- Block protected traffic when the VPN is unavailable — default.
- Allow direct fallback — explicit user opt-in only.

Protect against:

- DNS leaks.
- IPv4 leaks.
- IPv6 leaks.
- Accidental cross-VPN routing.
- Temporary route loss during reconnection.
- Network changes.
- Stale routes.

Avoid disabling IPv6 globally.

If IPv6 is unsupported by a particular VPN, block affected protected IPv6 traffic or explicitly report the limitation.

Do not label leak protection as active until enforcement is actually installed and validated.

## 13. OpenConnect integration

Use the existing OpenConnect installation where appropriate.

Evaluate CLI integration against native library integration.

For CLI integration:

- Discover the executable location.
- Verify version compatibility.
- Assign a unique interface to every session.
- Use controlled connection and network configuration scripts.
- Capture necessary connection metadata.
- Capture process output asynchronously.
- Track process ownership.
- Handle authentication prompts.
- Support graceful termination.
- Handle unexpected process exits.

Do not pass plaintext passwords, cookies, OTP secrets, or private key passwords through command-line arguments.

Use supported secure authentication mechanisms.

Do not blindly execute OpenConnect's default network scripts if they overwrite DNS settings or default routes.

Develop an application-controlled network configuration mechanism where required.

Respect all applicable OpenConnect and driver licensing requirements.

## 14. GUI requirements

Design a modern, lightweight Windows desktop interface inspired by the simplicity of OpenConnect GUI.

The interface must include:

### Dashboard

- List of VPN profiles.
- Connection status.
- Connect and disconnect controls.
- Connect all and disconnect all.
- Tunnel IP address.
- Connection duration.
- Uploaded and downloaded bytes where measurable.
- Number of assigned routing rules.
- Default network status.
- Routing engine status.

### Profile editor

- General settings.
- Authentication settings.
- Protocol settings.
- Certificates.
- DNS configuration.
- Routing rules.
- Advanced options.
- Test connection.
- Save and cancel.

### Routing management

- List of active routes.
- Destination.
- Associated VPN.
- Interface identifier.
- Route type.
- Route status.
- Conflict indicators.
- Route source.
- DNS-derived route expiration.
- Search and filtering.

### Destination tester

Allow the user to enter a hostname or IP address.

Display:

- Matched routing rule.
- Expected VPN profile.
- DNS resolver selected.
- Resolved IP addresses.
- Actual Windows-selected interface.
- Actual next hop.
- Connection test result.
- Conflict or leakage warning.

Distinguish predicted routing decisions from observed network behavior.

### Diagnostics

- Per-profile logs.
- Application logs.
- Current route table.
- DNS policies.
- Adapter details.
- Connection errors.
- Exportable sanitized diagnostic report.

### System tray

- Active VPN count.
- Quick connect and disconnect.
- Open dashboard.
- Notifications.
- Exit behavior.
- Option to keep VPN connections running when the GUI closes.

Support Windows light and dark themes.

## 15. Security requirements

Implement security from the beginning.

- Store credentials using Windows Credential Manager or DPAPI.
- Never store passwords in plaintext JSON.
- Never log passwords, authentication cookies, session tokens, OTP values, or private keys.
- Validate server certificates by default.
- Support explicit trusted CA configuration.
- Do not silently disable certificate validation.
- Authenticate and authorize Named Pipe clients.
- Restrict IPC permissions using Windows ACLs.
- Validate all IPC payloads.
- Prevent command injection.
- Avoid shell string concatenation.
- Restrict privileged operations to supported application commands.
- Protect service configuration against unauthorized modification.
- Avoid exposing a local unauthenticated HTTP management server.
- Run the GUI without administrator privileges where possible.
- Minimize Windows Service privileges.
- Verify dependency integrity.
- Document third-party licenses.

Do not bypass corporate VPN security controls, mandatory endpoint checks, or authentication policies.

## 16. Network recovery and cleanup

Implement transactional network configuration.

Before applying changes:

- Capture the relevant network state.
- Identify existing routes and DNS policies.
- Detect conflicts.
- Build a change plan.
- Apply application-owned modifications.
- Verify successful application.
- Roll back failed operations.

Support recovery after:

- Application crash.
- Windows Service crash.
- OpenConnect crash.
- VPN server disconnect.
- Windows sleep and resume.
- Wi-Fi disconnection.
- Switching between Wi-Fi and Ethernet.
- DHCP address changes.
- Windows restart.
- Application uninstall.

Maintain a durable ownership journal of network changes.

On startup, reconcile stale application-owned routes and DNS policies.

Do not overwrite unrelated network changes that occurred after the original configuration snapshot.

Provide a recovery utility capable of safely removing stale application-owned network settings.

Never implement recovery by globally resetting Windows networking.

## 17. Testing strategy

Testing is mandatory. Do not stop after successfully compiling the application.

### Unit tests

Test:

- Profile validation.
- Domain matching.
- Wildcard matching.
- CIDR matching.
- Rule precedence.
- Route conflicts.
- DNS TTL handling.
- Connection state transitions.
- Reconnection behavior.
- Configuration serialization.
- IPC validation.
- Secret redaction.

### Integration tests

Test:

- OpenConnect process lifecycle.
- Windows Service lifecycle.
- IPC communication.
- Adapter identification.
- Route creation and removal.
- DNS policy creation and removal.
- Error handling.
- Transaction rollback.
- Ownership tracking.
- Crash recovery.

### Real networking tests

Where authorized test infrastructure is available, establish at least two independent OpenConnect-compatible VPN servers.

Use existing authorized VPN profiles with user participation, or create an isolated test environment using ocserv and Linux VMs or other suitable infrastructure.

Example:

VPN A:
- Private subnet: 10.210.0.0/24.
- Private DNS namespace: a.vpn.test.

VPN B:
- Private subnet: 10.220.0.0/24.
- Private DNS namespace: b.vpn.test.

Each VPN should provide a test HTTP endpoint that returns a unique server identifier.

The private DNS namespaces must be resolved only by their intended test resolvers.

Validate:

1. VPN A connects successfully.
2. VPN B connects successfully while VPN A remains connected.
3. Both tunnel adapters exist independently.
4. Both VPNs can transfer traffic concurrently.
5. Traffic to network A uses adapter A.
6. Traffic to network B uses adapter B.
7. Ordinary internet traffic uses the physical adapter.
8. VPN A domain queries use VPN A's DNS resolver.
9. VPN B domain queries use VPN B's DNS resolver.
10. Wildcard domain rules work through the supported resolution path.
11. DNS changes update routes correctly.
12. Disconnecting VPN A does not affect VPN B.
13. Protected VPN A traffic is blocked after disconnection.
14. Normal internet access remains operational.
15. Reconnecting VPN A restores its routes.
16. Connecting profiles in reverse order works.
17. Application shutdown performs appropriate cleanup.
18. Unexpected process termination does not leave unsafe routes.
19. Sleep and resume recover correctly.
20. Overlapping subnet conflicts are detected.
21. Shared destination IP conflicts are detected.
22. Credentials are absent from logs and process arguments.
23. DNS leakage checks pass.
24. IPv6 behavior is explicitly verified.
25. Uninstall removes application-owned network settings.

Use actual networking evidence, such as:

- Get-NetAdapter.
- Get-NetRoute.
- Find-NetRoute.
- Get-NetIPConfiguration.
- Get-DnsClientNrptRule.
- Resolve-DnsName.
- Test-NetConnection.
- curl.exe.
- pktmon or Wireshark, where available.

Do not rely exclusively on ping or process status.

Verify selected interfaces using actual routing data and, where necessary, packet capture.

Mock-based tests must never be reported as successful real VPN tests.

Do not invent VPN credentials, server availability, or test results.

## 18. Performance requirements

The application should be lightweight and suitable for continuous background use.

Performance goals:

- Idle GUI memory below 100 MB where reasonably achievable.
- Idle management service memory below 60 MB, excluding VPN engine and driver overhead.
- Near-zero idle CPU utilization.
- Responsive GUI during authentication and connection operations.
- Minimal routing overhead.
- Bounded DNS cache.
- Bounded logging storage.
- No aggressive network polling.
- Prefer event-driven Windows network notifications.

Treat these numbers as performance targets, not guaranteed results.

Measure actual resource utilization with multiple active VPN sessions and report the results.

## 19. Build and installer

Provide:

- Debug build.
- Release build.
- Windows x64 executable.
- Windows Service installation.
- Required dependency installation.
- Signed upstream driver installation where required.
- Start Menu shortcut.
- Uninstall support.
- Upgrade support.
- Version information.

The installer must not silently replace existing OpenConnect installations.

Use trusted and properly licensed dependency distributions.

Document administrator privilege requirements.

Never enable Windows test-signing mode or disable driver signature enforcement as an installation workaround.

## 20. Development execution stages

### Stage 1 — Feasibility and proof of concept

- Inspect the machine.
- Verify OpenConnect compatibility.
- Demonstrate two independent tunnel interfaces.
- Validate concurrent VPN operation where authorized servers are available.
- Verify destination-based IP routing.
- Verify the original default route is preserved.
- Record experimental evidence.

### Stage 2 — Core VPN management

- Implement VPN session management.
- Implement profile storage.
- Implement authentication.
- Implement Windows Service.
- Implement secured IPC.
- Implement connection lifecycle handling.

### Stage 3 — Routing and DNS

- Implement IP and CIDR routing.
- Implement DNS policies.
- Implement domain-derived routing.
- Implement conflict detection.
- Implement transactional network configuration.

### Stage 4 — Security and recovery

- Implement secure credential storage.
- Implement traffic leak prevention.
- Implement recovery mechanisms.
- Validate privilege boundaries.

### Stage 5 — Desktop application

- Implement the complete WPF GUI.
- Implement profile management.
- Implement routing management.
- Implement diagnostics.
- Implement system tray integration.

### Stage 6 — Testing and distribution

- Execute automated tests.
- Execute real networking tests.
- Measure performance.
- Build the installer.
- Test installation and uninstallation.
- Generate documentation.

Do not build the full GUI before establishing a credible networking proof of concept.

If real VPN testing requires credentials, an MFA response, external infrastructure, or administrator approval, complete all independent work and clearly document the remaining blocked tests.

Request explicit permission before performing potentially disruptive system-level network changes or installing drivers.

## 21. Required deliverables

Produce:

- Complete application source code.
- Compilable Visual Studio solution.
- Windows desktop application.
- Windows background service.
- Release executable.
- Windows installer.
- Automated test suite.
- Real network test scripts.
- Recovery and cleanup utility.
- Sample VPN configurations without secrets.

Required documentation:

```text
README.md
FEASIBILITY_REPORT.md
ARCHITECTURE.md
NETWORKING_DESIGN.md
SECURITY.md
TEST_PLAN.md
TEST_RESULTS.md
PERFORMANCE_REPORT.md
KNOWN_LIMITATIONS.md
INSTALLATION.md
TROUBLESHOOTING.md
THIRD_PARTY_LICENSES.md
```

## 22. Definition of done

The application is considered functionally complete only when:

- At least two independent authorized VPN connections have been demonstrated simultaneously.
- Each VPN has its own functional tunnel.
- Private IP destinations use their designated VPN.
- Supported domain-based traffic uses its designated VPN.
- Unmatched traffic uses the original physical network.
- DNS resolution follows configured VPN policies.
- Disconnecting one VPN does not interrupt other VPNs.
- Protected traffic does not silently leak through the physical network.
- Conflicting configurations are detected.
- Network changes are safely reversible.
- Credentials are securely stored.
- The GUI accurately reflects actual networking state.
- The application can be built and installed successfully.
- Test results contain reproducible evidence.

## 23. Execution instructions

Work directly in the project workspace.

Do not merely provide code snippets or tell me what commands to execute when you have the necessary tools and permissions to execute them yourself.

Inspect existing files before modifying them.

Create a structured implementation plan and maintain progress in the project documentation.

Build incrementally. Run relevant tests after every major implementation stage.

Investigate and resolve build errors instead of ignoring them.

Use official documentation and maintained dependencies.

Do not introduce placeholder networking functionality and label it as complete.

Do not fabricate results.

Classify every feature as:

- Implemented and verified.
- Implemented but not verified.
- Partially implemented.
- Blocked.
- Unsupported.

If a requirement cannot be implemented reliably using the available Windows networking APIs, explain why, provide evidence, and implement the safest technically viable alternative.

Start with Stage 1: inspect the current Windows environment, investigate the installed OpenConnect implementation, and establish the multi-VPN networking proof of concept before proceeding to the full application.