# TunSplit

**Use several VPNs at the same time on Windows, and choose which websites go through which VPN.**

Normally a VPN client sends *all* your traffic through one VPN, and connecting a second VPN breaks the first. TunSplit lets you connect several OpenConnect (Cisco AnyConnect compatible) and OpenVPN connections at once, and you decide where each destination goes:

```
gitlab.company-a.com   ──►  VPN A
*.company-b.internal   ──►  VPN B
10.20.0.0/16           ──►  VPN B
everything else        ──►  your normal internet connection
```

> **Preview (0.1.x).** It works and is tested against local test servers, but **not yet against a production VPN**. Please read [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) before you rely on it.

---

## Setup

The installer is not included in the repository. You create it on your own PC with one command.

### Step 1: Install the requirements (once)

You need **Windows 10 or 11 (64-bit)** and **administrator rights**. Install these three tools:

| Tool | Download |
|---|---|
| **Git** | <https://git-scm.com/download/win> |
| **Rust** | <https://rustup.rs> (download and run `rustup-init.exe`) |
| **Python 3** | <https://www.python.org/downloads/> (tick **Add python.exe to PATH**) |

Then open **PowerShell** and run:

```powershell
rustup toolchain install stable-x86_64-pc-windows-gnu
rustup default stable-x86_64-pc-windows-gnu
```

> If PowerShell says *"running scripts is disabled on this system"*, run this once:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

### Step 2: Get the code

```powershell
git clone <this repository's URL> tunsplit
cd tunsplit
```

### Step 3: Build and install

```powershell
.\setup.ps1
```

This downloads the VPN engines TunSplit needs (OpenConnect and OpenVPN, about 60 MB, from their official sites, hash-checked), builds TunSplit, creates the installer `dist\TunSplit-<version>-x64.msi` and opens it. The first run takes a few minutes.

In the installer, accept the license, click **Install**, allow the Windows administrator prompt, and tick **Start TunSplit** at the end.

> Only want the `.msi` file, for example to install it on another PC? Run `.\setup.ps1 -BuildOnly`.

### Step 4: Add your VPNs

1. In TunSplit, click **Add profile**, or import your existing profiles with **Import from OpenConnect-GUI** or **Import OpenVPN profiles**.
2. Enter the VPN server and your username.
3. Under **Rules**, add what should go through this VPN, for example `gitlab.company.com`, `*.company.com` or `10.20.0.0/16`.
4. Click **Save**, then **Connect**, and enter your password. Tick **Remember** to save it in Windows Credential Manager.
5. Repeat for your other VPNs. Everything without a rule keeps using your normal connection.

Upgrading, uninstalling and troubleshooting are covered in [INSTALLATION.md](INSTALLATION.md).

---

## Files that are not in the repository

Some files are left out of the repository on purpose (see [`.gitignore`](.gitignore)). They are recreated by a command:

| Not in the repository | What it is | Recreate with |
|---|---|---|
| `dist\` (the `.msi` installer) | the TunSplit installer | `.\setup.ps1 -BuildOnly` |
| `target\` | the compiled program | `.\setup.ps1 -BuildOnly` |
| `third_party\download\`, `third_party\oc-extract\` | the OpenConnect and OpenVPN engines and build tools | `.\scripts\restore.ps1` |

`.\setup.ps1` runs `restore.ps1` for you, so you normally never need it on its own. To delete the downloaded engines and download them again, run `.\scripts\restore.ps1 -Force`.

**Personal files are never committed:** VPN profiles (`*.ovpn`), keys and certificates (`*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.crt`, …), `.env` files and exported registry files (`*.reg`). These cannot be recreated from the repository, so keep your own backups.

---

## License

GPL-3.0-or-later (see [LICENSE](LICENSE)). The bundled OpenConnect and OpenVPN engines keep their own licenses: see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) and [`third_party/licenses/`](third_party/licenses/).
