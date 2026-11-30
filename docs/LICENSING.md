# Licence obligations and how this repository meets them

Recorded 2026-11-30 from the upstream trees at the pinned commits.

| Component | Licence | Obligation | How it is met |
| --- | --- | --- | --- |
| pi-hole/FTL (daemon, API, webserver) | EUPL-1.2 | Keep the licence text and notices; make the source available; distribute modifications of the Work under EUPL | `/usr/share/doc/pihole/licenses/FTL-EUPL-1.2.txt`. Source: this repository's `Dockerfile` pins `pi-hole/FTL` at `APP_COMMIT` (public) and builds it unmodified. |
| pi-hole/web | EUPL-1.2 | Same | `web-EUPL-1.2.txt`; pinned at `WEB_COMMIT`; copied unmodified. |
| Vendored web assets (`web/vendor`) | various (MIT mostly) | Keep each notice | `web-vendor-LICENSE.txt`; the files are shipped in place under `/var/www/html/admin/vendor`. |
| dnsmasq fork `pi-hole-v2.93+42` (in FTL) | GPL-2.0 or GPL-3.0 | Source offer, licence text | `dnsmasq-GPL-3.0.txt`; the source is the FTL tree at `APP_COMMIT`. |
| sqlite, Lua, civetweb, cJSON, miniz, tre-regex, tomlc17, inspect.lua (in FTL) | public domain, MIT, BSD-style | Keep the notice | Notices cut from the sources by `scripts/collect-notices.sh` into `/usr/share/doc/pihole/licenses/`; versions in `components.txt`. |
| gmp, nettle, libidn2, libunistring (static, Alpine) | `LGPL-3.0-or-later OR GPL-2.0-or-later` | Source and the means to rebuild | The GPL-2.0-or-later option is taken, which EUPL-1.2 Appendix lists as compatible. Corresponding source: the Alpine package sources (the exact set is in `build-apk-packages.txt`) and this public, reproducible build recipe. Texts: `GPL-2.0-only.txt`, `LGPL-3.0-only.txt`. |
| mbedtls (static, Alpine) | `Apache-2.0 OR GPL-2.0-or-later` | Notice, licence text | `Apache-2.0.txt`. |
| musl, libgcc runtime (static, Alpine) | MIT; GPL with Runtime Library Exception | Notice | Listed in `build-apk-packages.txt`. |

No source patch to FTL or web is carried. The files this repository adds (Dockerfile, `scripts/`, workflows) only build or
describe the Work and are not modifications of it, so the packaging is licensed EUPL-1.2 to match upstream rather than because
it is required. If a source patch is ever carried, it must be published in this repository under EUPL-1.2 and listed here.

The image label `org.opencontainers.image.licenses` lists every licence above that is a grant under which code in the image is
redistributed (EUPL-1.2, GPL-2.0-only and GPL-3.0-only for the dnsmasq fork, GPL-2.0-or-later and LGPL-3.0-or-later for the Alpine
libraries, Apache-2.0 for mbedtls, MIT). `/usr/share/doc/pihole/SOURCE.txt` states the corresponding source.

Trademark: "Pi-hole" and "FTLDNS" are trademarks of Pi-hole LLC (see
<https://pi-hole.net/trademark-rules-and-brand-guidelines/>). EUPL-1.2 Article 5 grants no trademark rights. This image is
unofficial and says so in the README, the image labels and here. The name `pihole-hardened` follows this project's naming rule
and is subject to the user confirming it is acceptable (open question Q3).
