# Licence texts carried in this repository

These texts are copied into the image at `/usr/share/doc/pihole/licenses/`. They are the licence alternatives that apply to
the Alpine libraries linked statically into `pihole-FTL` (gmp, nettle, libidn2 and libunistring offer `LGPL-3.0-or-later OR
GPL-2.0-or-later`; mbedtls offers `Apache-2.0 OR GPL-2.0-or-later`), taken from the SPDX licence list at a pinned commit.

Source: `https://github.com/spdx/license-list-data` at `cc4fe1ac462bd3ad3c81a07234baf7d9541ee871`, `text/<id>.txt`.

| File | sha256 |
| --- | --- |
| `GPL-2.0-only.txt` | `aaf135472f81c5b4a0dca9367e5bb5e9750032b5bebe5442b36e4c0a47430df3` |
| `LGPL-3.0-only.txt` | `996af0513df21f7496288951c41428a03c174e9e4a9d63665c57d670f845ccb1` |
| `Apache-2.0.txt` | `074e6e32c86a4c0ef8b3ed25b721ca23aca83df277cd88106ef7177c354615ff` |

The EUPL-1.2 text of the packaging repository's own `LICENSE` is `text/EUPL-1.2.txt` from the same commit. The GPL-3.0 text
for dnsmasq, the EUPL-1.2 text of FTL and web, and the notices of the vendored C components are taken from the upstream trees
at build time by `scripts/collect-notices.sh`.
