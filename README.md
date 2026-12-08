# TunSplit

**Use several VPNs at the same time on Windows, and choose which websites go through which VPN.**

Normally a VPN client sends *all* your traffic through one VPN, and connecting a second VPN breaks the first. TunSplit lets you connect several OpenConnect (Cisco AnyConnect compatible) and OpenVPN connections at once, and you decide where each destination goes:

```
gitlab.company-a.com   ──►  VPN A
*.company-b.internal   ──►  VPN B
10.20.0.0/16           ──►  VPN B
everything else        ──►  your normal internet connection
```

> **Preview (0.1.x).** It works and is tested end to end against local test servers, but **not yet against a production VPN**. Please read [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) before you rely on it.

---

## Contents

1. [Install and use (for users)](#1-install-and-use-for-users)
2. [Build from source (for developers)](#2-build-from-source-for-developers)
3. [Files that are not in git, and how to get them back](#3-files-that-are-not-in-git-and-how-to-get-them-back)
4. [How it works](#4-how-it-works)
5. [Project layout](#5-project-layout)
6. [Where TunSplit keeps your data](#6-where-tunsplit-keeps-your-data)
7. [License](#7-license)

---

## 1. Install and use (for users)

**You need:** Windows 10 or 11 (64-bit) and administrator rights. Nothing else; the installer contains everything.

1. Download `TunSplit-<version>-x64.msi` from this repository's **Releases** page.
2. Double-click it. If Windows SmartScreen says *"Windows protected your PC"*, click **More info → Run anyway** (the preview is not code-signed).
3. Click through the installer and tick **Start TunSplit** at the end.
4. In TunSplit:
   1. Click **Add profile** (or **Import** your existing OpenConnect-GUI or OpenVPN Connect profiles).
   2. Enter the VPN server and your username.
   3. Under **Rules**, add what should go through this VPN, for example `gitlab.company.com`, `*.company.com` or `10.20.0.0/16`.
   4. Click **Save**, then **Connect**, and enter your password. Tick **Remember** to save it in Windows Credential Manager.
5. Repeat for your other VPNs. Everything you did not add a rule for keeps using your normal connection.

Upgrading, uninstalling and troubleshooting are covered in [INSTALLATION.md](INSTALLATION.md).

---

## 2. Build from source (for developers)

### What you need (one-time setup)

| Tool | Why | How to get it |
|---|---|---|
| **Git** | clone the repo | <https://git-scm.com> |
| **Rust** (stable) | compiles the app | <https://rustup.rs>, then run the commands below |
| **Python 3** | generates the license files | <https://python.org> or `winget install Python.Python.3.12` |

Visual Studio is **not** needed. Use Rust's GNU toolchain:

```powershell
rustup toolchain install stable-x86_64-pc-windows-gnu
rustup default stable-x86_64-pc-windows-gnu
rustup component add llvm-tools     # optional: lets the build check the exe's DLL imports
```

### Build in three commands

Open **PowerShell** and run:

```powershell
git clone <this repository's URL> tunsplit
cd tunsplit
.\scripts\restore.ps1      # download the third-party engines and tools (about 60 MB, once)
.\scripts\build.ps1        # test, build and package
```

The installer appears in `dist\TunSplit-<version>-x64.msi`.

> If PowerShell says *"running scripts is disabled on this system"*, run this once:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

### Build options

| Command | What it does |
|---|---|
| `.\scripts\build.ps1` | Raises the patch version, runs all tests, builds the release exes and the MSI |
| `.\scripts\build.ps1 -SkipTests` | Same, without the tests |
| `.\scripts\build.ps1 -NoBump` | Same, without changing the version number |
| `cargo test --workspace -- --test-threads=1` | Only the tests |
| `cargo build -p multivpn-desktop -p multivpn-service` | Only a debug build of the app and the service |

### Running the end-to-end test (optional)

The `testbed/` folder starts two local test VPN servers in Docker (test-only logins, reachable only from your own PC). You need **Docker Desktop** and an **administrator** PowerShell.

```powershell
cargo build                                                  # debug build, including the test client
$env:MULTIVPN_OPENCONNECT = "$PWD\third_party\oc-extract\openconnect.exe"
cd testbed; docker compose up -d; cd ..
.\target\debug\TunSplitService.exe console                   # keep this window open
# in a second administrator window:
.\testbed\e2e.ps1 -OpenConnect .\third_party\oc-extract\openconnect.exe
```

`e2e.ps1` prints PASS/FAIL for each check. `testbed\install-test.ps1 -Msi <path to msi>` tests install, upgrade and uninstall of a built MSI. The latest results are in [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md).

---

## 3. Files that are not in git, and how to get them back

To keep the repository small and free of personal data, some files are listed in [`.gitignore`](.gitignore) and are **not** committed. Each kind can be restored with one command:

| Not in git | What it is | Restore with |
|---|---|---|
| `third_party\oc-extract\` | OpenConnect 9.21 engine (official CI build) | `.\scripts\restore.ps1` |
| `third_party\download\` | OpenVPN 2.6.23, the ovpn-dco driver, WiX 3.14, 7-Zip | `.\scripts\restore.ps1` |
| `target\` | compiled program | `.\scripts\build.ps1` (or `cargo build`) |
| `dist\` | finished `.msi` installers | `.\scripts\build.ps1` |
| `*.log`, `testbed\install-test-result.txt` | test and build output | run the tests again |

`restore.ps1` downloads every file from its **official source** and checks its **SHA-256 hash**. It stops if anything does not match. It never installs or runs anything; installers are only unpacked. Running it again skips files you already have. To start completely fresh:

```powershell
.\scripts\restore.ps1 -Force     # delete and re-download all third-party files
```

**Never committed (personal data):** VPN profiles (`*.ovpn`), keys and certificates (`*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.crt`, …), `.env` files, exported registry files (`*.reg`) and copies of TunSplit's own data files (`config.json`, `settings.json`, …). These are personal and cannot be restored from the repository. Keep your own backups.

> **Tip:** before you push, run `git status` and check that nothing personal is listed. To see why a file is ignored, run `git check-ignore -v <file>`.

---

## 4. How it works

- **TunSplit.exe** is the desktop app. It runs as you and never changes the network itself.
- **TunSplitService.exe** is a Windows service that does the network work. The app talks to it over a named pipe that only administrators, SYSTEM and signed-in users can open.
- For every connected profile, the service starts its own `openconnect.exe` or `openvpn.exe` with its own network adapter. The VPN programs are not allowed to change routes or DNS themselves.
- When a tunnel comes up, the service adds **only** the routes for your rules, a DNS rule so that only your listed names are resolved by that VPN's DNS server, and firewall (WFP) filters so that those destinations can **never leak** onto your normal connection, even while the VPN is reconnecting.
- On disconnect, or if the service stops, every route, DNS rule, filter and adapter it added is removed.
- Passwords go to the VPN program through a pipe and are never written to disk, command lines or logs.

---

## 5. Project layout

| Path | Contents |
|---|---|
| `src/multivpn-desktop` | The desktop app (egui), tray icon, sign-in dialog, UI tests |
| `src/multivpn-service` | The Windows service: sessions, routes, DNS (NRPT + local resolver), WFP leak protection |
| `src/multivpn-core` | Rule model, validation, conflict checks, route planner, connection state machine |
| `src/multivpn-contracts` | Messages between the app and the service |
| `src/multivpn-security` | Secret handling and log redaction |
| `tools/xtask` | Icon generation, exe stamping, `ipc` test client |
| `scripts/` | `restore.ps1` (third-party downloads) and `build.ps1` (build + MSI) |
| `installer/` | WiX installer source |
| `testbed/` | Docker test VPN servers and end-to-end tests |
| `third_party/licenses/` | Licenses and notices for the bundled OpenConnect and OpenVPN |
| `docs/` | Original requirements, feasibility report and test results |

The crates are still called `multivpn-*` (the project's earlier name); renaming them would change where existing installs keep their data.

---

## 6. Where TunSplit keeps your data

| Location | Contents |
|---|---|
| `%APPDATA%\MultiVPN Manager\` | Your profiles and app log. Profiles hold only a *reference* to a saved password, never the password. |
| `%ProgramData%\MultiVPN Manager\` | The service's copy of the profiles and its log (secrets removed). |
| Windows Credential Manager, entries `MultiVPN/<profile>` | Saved passwords |

These are kept when you uninstall; see [INSTALLATION.md](INSTALLATION.md#uninstall) to remove them.

---

## 7. License

TunSplit is free software under the **GPL-3.0-or-later** license (see [LICENSE](LICENSE)). It bundles unmodified copies of OpenConnect and OpenVPN as separate programs; their licenses are listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) and [`third_party/licenses/`](third_party/licenses/).
