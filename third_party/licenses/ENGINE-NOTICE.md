# OpenConnect engine: third-party notice

MultiVPN Manager installs an unmodified copy of the OpenConnect command-line
client in `<install folder>\openconnect\`. MultiVPN starts it as a separate
program; MultiVPN itself is not linked against any of these libraries.

Source of the binaries: the official OpenConnect **v9.21** Windows (MinGW64)
build published by the OpenConnect project's GitLab CI. They are not signed by
the OpenConnect project. SHA-256 of the two main files as shipped:

| File | SHA-256 |
|---|---|
| openconnect.exe | CAB1D965E403E0B435E90506D358B6345894DA0360ADCD7E846E27A41F870D96 |
| wintun.dll | E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE (identical to wintun.net/builds/wintun-0.14.1.zip, signed by WireGuard LLC) |

| File | Component | License | Source code |
|---|---|---|---|
| openconnect.exe, libopenconnect-5.dll | OpenConnect 9.21 | LGPL-2.1 (`LGPL-2.1.txt`) | https://gitlab.com/openconnect/openconnect (tag v9.21) |
| libgnutls-30.dll | GnuTLS | LGPL-2.1-or-later (`LGPL-2.1.txt`) | https://gitlab.com/gnutls/gnutls |
| libnettle-8.dll, libhogweed-6.dll | Nettle | LGPL-3.0-or-later or GPL-2.0-or-later (`LGPL-3.0.txt`) | https://git.lysator.liu.se/nettle/nettle |
| libgmp-10.dll | GNU MP | LGPL-3.0-or-later or GPL-2.0-or-later (`LGPL-3.0.txt`) | https://gmplib.org/ |
| libtasn1-6.dll | GNU Libtasn1 | LGPL-2.1-or-later (`LGPL-2.1.txt`) | https://gitlab.com/gnutls/libtasn1 |
| libstoken-1.dll | stoken | LGPL-2.1-or-later (`LGPL-2.1.txt`) | https://github.com/stoken-dev/stoken |
| libintl-8.dll | GNU gettext runtime 0.23.1 | LGPL-2.1-or-later (`LGPL-2.1.txt`) | https://www.gnu.org/software/gettext/ |
| iconv.dll | GNU libiconv | LGPL-2.1-or-later (`LGPL-2.1.txt`) | https://www.gnu.org/software/libiconv/ |
| libxml2-2.dll | libxml2 | MIT (`libxml2-Copyright.txt`) | https://gitlab.gnome.org/GNOME/libxml2 |
| zlib1.dll | zlib 1.3.2 | zlib (`zlib-LICENSE.txt`) | https://zlib.net/ |
| liblz4.dll | LZ4 library | BSD-2-Clause (`lz4-LICENSE.txt`) | https://github.com/lz4/lz4 |
| libwinpthread-1.dll | MinGW-w64 winpthreads | MIT and BSD (`winpthreads-COPYING.txt`) | https://github.com/mingw-w64/mingw-w64 |
| libgcc_s_seh-1.dll | GCC runtime library | GPL-3.0-or-later with the GCC Runtime Library Exception 3.1 (`GCC-exception-3.1.txt`; GPL text in `LICENSE.txt`) | https://gcc.gnu.org/ |
| wintun.dll | Wintun 0.14.1 | Wintun Prebuilt Binaries License (`Wintun-LICENSE.txt`); redistributed unmodified alongside OpenConnect, which uses it only through its API | https://www.wintun.net/ |

Versions are given where the files carry them; the other libraries are the
versions shipped in that OpenConnect build.

**Written offer.** The LGPL components above are distributed in unmodified
binary form. Their complete corresponding source code is available from the
locations listed. On request, the MultiVPN Manager maintainers will also
provide the exact source archives for these binaries for at least three years
from the date of this release.

Wintun installs a network driver the first time a tunnel is opened. It is not
removed when MultiVPN Manager is uninstalled; it is shared with other software
that uses Wintun (for example WireGuard).
