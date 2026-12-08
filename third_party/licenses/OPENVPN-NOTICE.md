# OpenVPN engine: third-party notice

TunSplit installs unmodified copies of the OpenVPN 2.6.23 command-line client
and of OpenVPN's data-channel-offload driver in `<install folder>\openvpn\`.
The TunSplit service starts `openvpn.exe` as a separate program for OpenVPN
profiles; TunSplit is not linked against any of these files.

"OpenVPN" is a trademark of OpenVPN Inc. TunSplit is not affiliated with or
endorsed by OpenVPN Inc.

## Source of the binaries

- `openvpn.exe`, `libssl-3-x64.dll`, `libcrypto-3-x64.dll`,
  `libpkcs11-helper-1.dll`, `vcruntime140.dll`, `tapctl.exe`: extracted
  (administrative install, no changes) from the official
  `OpenVPN-2.6.23-I002-amd64.msi`, downloaded from
  https://swupdate.openvpn.org/community/releases/ and Authenticode-signed by
  OpenVPN Inc. MSI SHA-256:
  31809E97DEBE44C12BE06ED892C2A43E55B67B31CB852827B7EC8F2D6C0B8DC6.
- `driver\win10\*`, `driver\win11\*`: the ovpn-dco 1.3.4 driver package
  (`ovpn-dco-win-1.3.4-amd64.zip` from
  https://github.com/OpenVPN/ovpn-dco-win/releases), signed by Microsoft
  Windows Hardware Compatibility Publisher. Archive SHA-256:
  2C2E9F7DF5B3B35F246F213F58E928C3629FEF0585D8C79B135A9F4EA3B0BB41.

`scripts/build.ps1` checks the SHA-256 of every file before packaging.

| File | Component | License | Source code |
|---|---|---|---|
| openvpn.exe, tapctl.exe | OpenVPN 2.6.23 | GPL-2.0 with the OpenSSL linking exception (`OpenVPN-license.txt`) | https://github.com/OpenVPN/openvpn (tag v2.6.23) |
| libssl-3-x64.dll, libcrypto-3-x64.dll | OpenSSL 3.6.5 | Apache-2.0 (`OpenVPN-license.txt`) | https://github.com/openssl/openssl |
| libpkcs11-helper-1.dll | pkcs11-helper | BSD-3-Clause or GPL-2.0 (`OpenVPN-license.txt`) | https://github.com/OpenSC/pkcs11-helper |
| vcruntime140.dll | Microsoft Visual C++ runtime | Microsoft Visual C++ redistributable terms, as shipped in the OpenVPN installer | Microsoft |
| driver\…\ovpn-dco.* | ovpn-dco-win 1.3.4 | MIT | https://github.com/OpenVPN/ovpn-dco-win (tag 1.3.4) |
| (in openvpn.exe) | LZO 2.10, LZ4 | GPL-2.0 / BSD-2-Clause (`OpenVPN-license.txt`) | see `OpenVPN-license.txt` |

`OpenVPN-license.txt` is the license file from the same OpenVPN installer; it
contains the GPL-2.0 text and the licenses of every component listed above.

**Written offer.** OpenVPN is distributed here in unmodified binary form. Its
complete corresponding source code is available at the location above. On
request, the TunSplit maintainers will also provide the exact source archive
for these binaries for at least three years from the date of this release.

## The driver

The first time an OpenVPN profile connects, the TunSplit service installs the
ovpn-dco driver if Windows does not have it yet (OpenVPN Connect and OpenVPN
GUI install the same driver) and creates one network adapter per OpenVPN
profile, named `MultiVPN-<profile id>`. Deleting the profile in TunSplit
removes its adapter. The driver stays installed after TunSplit is removed,
because other OpenVPN software uses it too.
