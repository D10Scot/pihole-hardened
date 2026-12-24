# Licence obligations and how this repository meets them

Recorded 2026-11-30, re-checked 2026-12-22, from the upstream trees at the pinned commits.

| Component | Licence | Obligation | How it is met |
| --- | --- | --- | --- |
| pi-hole/FTL (daemon, API, webserver) | EUPL-1.2 | Keep the licence text and notices; make the source available; distribute modifications of the Work under EUPL | `/usr/share/doc/pihole/licenses/FTL-EUPL-1.2.txt`. Source: this repository's `Dockerfile` pins `pi-hole/FTL` at `APP_COMMIT` (public) and builds it unmodified. |
| pi-hole/web | EUPL-1.2 | Same | `web-EUPL-1.2.txt`; pinned at `WEB_COMMIT`; copied unmodified except the vendored DataTables JavaScript (see the DataTables row below). |
| pi-hole/pi-hole (core): `gravity/` and its SQL scripts | EUPL-1.2 | Keep the notice; distribute the port, a derived work of `gravity.sh`, under EUPL-1.2 | `core-EUPL-1.2.txt`. `gravity/` in this repository is the port's source; the SQL scripts are embedded unmodified from `CORE_COMMIT`. |
| Go standard library and runtime (in `/usr/local/bin/pihole`) | BSD-3-Clause | Reproduce the notice in binary distributions | `Go-BSD-3-Clause.txt`, taken from the toolchain that built it. |
| Parts of the Go standard library with their own notice: `runtime/memmove` on amd64 (Inferno, Lucent and Vita Nuova), `math` (SunPro), the edwards25519 scalar code (fiat-crypto) | MIT; the SunPro permission; BSD-1-Clause | Keep each notice | `Go-memmove-Inferno-MIT.txt`, `Go-math-SunPro.txt`, `Go-fiat-crypto.txt`, cut by `scripts/collect-notices.sh` from the toolchain that built it. |
| Vendored web assets (`web/vendor`) | various (MIT mostly) | Keep each notice | `web-vendor-LICENSE.txt` is AdminLTE's MIT text only; the other libraries' notices travel in their in-file headers, which ship unmodified (the replaced DataTables JavaScript has its own row below; its stylesheet is upstream's, shipped unmodified); the files are shipped in place under `/var/www/html/admin/vendor`. |
| DataTables 1.13.11 core and Bootstrap 3 integration, JavaScript only (replaces upstream's vendored 1.10.21; our `pihole-compat.js`, EUPL-1.2, is appended) | MIT | Copyright and permission notice | `datatables.net-MIT.txt` and `datatables.net-bs-MIT.txt` in `/usr/share/doc/pihole/licenses/`; the JavaScript header comments are kept. Source: `vendor-overrides/datatables/`. |
| dnsmasq fork `pi-hole-v2.93+73` (in FTL) | GPL-2.0 or GPL-3.0 | Source offer, licence text | `dnsmasq-GPL-3.0.txt`; the source is the FTL tree at `APP_COMMIT`. |
| sqlite, Lua, civetweb, cJSON, miniz, tre-regex, tomlc17, inspect.lua (in FTL) | public domain, MIT, BSD-style | Keep the notice | Notices cut from the sources by `scripts/collect-notices.sh` into `/usr/share/doc/pihole/licenses/`; versions in `components.txt`. |
| gmp, nettle, libidn2, libunistring (static, Alpine) | `LGPL-3.0-or-later OR GPL-2.0-or-later` | Source and the means to rebuild | The GPL-2.0-or-later option is taken, which EUPL-1.2 Appendix lists as compatible. Source is not bundled: a GPL-2.0 s.3(b) written offer (3 years, cost of distribution, contact via the repository's issues) covers the exact versions in `build-apk-packages.txt`, with this public build recipe (`notices/WRITTEN-OFFER.txt`, appended to `SOURCE.txt`). Whether DHI's apk builds carry patches beyond upstream and Alpine's is unverified (KD-017). Texts: `GPL-2.0-only.txt`, `LGPL-3.0-only.txt`. |
| mbedtls (static, Alpine) | `Apache-2.0 OR GPL-2.0-or-later` | Notice, licence text | `Apache-2.0.txt`. |
| musl (static, Alpine) | MIT | Copyright and permission notice in binary copies | `licenses/musl-COPYRIGHT.txt` (musl `COPYRIGHT` at v1.2.6, hash in `notices/README.md`); smoke fails if it is missing. |
| libgcc runtime (static, Alpine) | GPL-3.0-or-later with the GCC Runtime Library Exception | Source offer | Covered by the written offer; the exception text is not separately shipped (recorded as a minor gap, KD-017). |

`gravity/` is a Go port of pi-hole's `gravity.sh`, so a derived work of it, and is distributed under EUPL-1.2 because that
licence requires it.

No source patch to FTL is carried. The web tree is shipped with one modification, made on 2026-12-23: `vendor/datatables/datatables.min.js` is
replaced with DataTables 1.13.11 (two unmodified package files, MIT) followed by `pihole-compat.js` (ours, EUPL-1.2: one line
that restores the processing text), instead of upstream's 1.10.21 (UD-002). Only the JavaScript
is replaced: `datatables.min.css` stays upstream's 1.10.21 stylesheet, because the Pi-hole themes are written for it and both
advisories are in the JavaScript. The main visible difference is a dimmer arrow on the sorted column (details in `vendor-overrides/datatables/README.md`). Every other web
file is copied as upstream ships it. The replacement files, their provenance and the script that
applies them are published in this repository (`vendor-overrides/datatables/`, `scripts/replace-datatables.sh`). The other files
this repository adds (Dockerfile, `scripts/`, workflows) only build or describe the Work, and the packaging is licensed EUPL-1.2
to match upstream. Any further change to FTL or web must be published in this repository under EUPL-1.2 and listed here.

The image label `org.opencontainers.image.licenses` lists every licence above that is a grant under which code in the image is
redistributed (EUPL-1.2, GPL-2.0-only or GPL-3.0-only for the dnsmasq fork, GPL-2.0-or-later and LGPL-3.0-or-later for the Alpine
libraries, Apache-2.0 for mbedtls, MIT, BSD-3-Clause for Go). `/usr/share/doc/pihole/SOURCE.txt` states the corresponding source.

Trademark: "Pi-hole" and "FTLDNS" are trademarks of Pi-hole LLC (see
<https://pi-hole.net/trademark-rules-and-brand-guidelines/>). EUPL-1.2 Article 5 grants no trademark rights. This image is
unofficial and says so in the README, the image labels and here. The name `pihole-hardened` follows this project's naming rule
and is subject to the user confirming it is acceptable (open question Q3).
