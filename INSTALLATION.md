# Installation

## Requirements

- Windows 10 or 11, 64-bit.
- Administrator rights to install (it installs a Windows service).
- Nothing else. The installer contains everything needed: the app, the service (both use only DLLs that are part of Windows) and private copies of the OpenConnect 9.21 engine (with its libraries and Wintun) and the OpenVPN 2.6.23 engine (with the ovpn-dco driver package). No Visual C++ runtime, .NET or separate OpenConnect install is needed.

## Install

1. Run `.\setup.ps1` in the repository (it creates and opens the installer), or run an already created `dist\TunSplit-<version>-x64.msi`.
2. If SmartScreen warns that the publisher is unknown (the preview is not code-signed), choose **More info → Run anyway**.
3. Accept the license, choose a folder (default `C:\Program Files\TunSplit`) and finish. Tick **Start TunSplit** to launch it.

The installer adds:

- `TunSplit.exe` (the app) and `TunSplitService.exe` in the install folder,
- the **TunSplit Service** (`TunSplitService`): runs as LocalSystem, starts automatically, restarts after a crash,
- `openconnect\`: OpenConnect 9.21, its DLLs and `wintun.dll`, used only by the service,
- `openvpn\`: OpenVPN 2.6.23 (official signed build), `tapctl.exe` and the ovpn-dco driver package, used only by the service,
- `licenses\` and `docs\`: license texts, the engine notice, README, KNOWN_LIMITATIONS, THIRD_PARTY_LICENSES and this file,
- a **TunSplit** shortcut in the Start menu and an entry in **Settings → Apps**.

It does not touch other VPN software or existing OpenConnect / OpenConnect-GUI installations, and it changes no network settings by itself. Network changes (adapters, routes, DNS rules, filters) happen only while you have a VPN connected in TunSplit, and are removed when you disconnect or the service stops. The Wintun driver is installed by Windows the first time a tunnel opens.

Silent install: `msiexec /i TunSplit-<version>-x64.msi /qn` (from an elevated prompt).

## First use

1. Open TunSplit. The header shows **Service running** once it has connected to the service.
2. Add a profile (or import one from OpenConnect-GUI, or import OpenVPN profiles from OpenVPN Connect or an .ovpn file), add its rules, and save.
3. Press **Connect**. Enter the password; tick **Remember** to save it in Windows Credential Manager.

## Upgrade

Run a newer MSI. It stops the service (disconnecting all VPNs), replaces the files, starts the service again, and keeps your profiles and saved passwords.

## Uninstall

Use **Settings → Apps → TunSplit → Uninstall**, or `msiexec /x TunSplit-<version>-x64.msi`. The service is stopped first, which disconnects all VPNs and removes every route, DNS rule and filter it added.

Kept after uninstall (delete them by hand if you want):

- `%APPDATA%\MultiVPN Manager`: your profiles and app log,
- `%ProgramData%\MultiVPN Manager`: the service's profile copy and log,
- saved passwords: Control Panel → Credential Manager → Windows Credentials → entries starting with `MultiVPN/`,
- the Wintun driver (shared with other software such as WireGuard).

## Troubleshooting

- **"The TunSplit background service is not running"**: open `services.msc` and start **TunSplit Service**. Its log is `%ProgramData%\MultiVPN Manager\logs\service.log`.
- **Connect fails with a certificate error**: set the server certificate pin in the profile (Certificates tab). The error message shows the server's `pin-sha256:` value.

## Creating the installer

The `.msi` is not part of the repository. Create it with `.\setup.ps1` (see [README.md](README.md#setup)); `.\setup.ps1 -BuildOnly` creates `dist\TunSplit-<version>-x64.msi` without opening it.

`scripts\restore.ps1` (run by `setup.ps1`) fetches the OpenConnect 9.21 `MinGW64/GnuTLS` CI build from the OpenConnect project on GitLab and unpacks its installer with 7-Zip (without running it) into `third_party\oc-extract`. `build.ps1` runs `restore.ps1` itself and checks the SHA-256 of every engine file it packages.
