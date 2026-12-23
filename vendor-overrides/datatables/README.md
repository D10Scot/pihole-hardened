# DataTables override

`pi-hole/web` v6.6.2 vendors DataTables 1.10.21 (the download builder bundle `bs/dt-1.10.21`: core plus the Bootstrap 3
integration). That version has two advisories: GHSA-m7j4-fhg6-xf5v (high, fixed in 1.10.22) and GHSA-h73q-5wmj-q8pj (medium,
fixed in 1.11.3). The image build replaces `vendor/datatables/datatables.min.js`, and only that file, with one made from DataTables 1.13.11
plus one small file of ours (`scripts/replace-datatables.sh`). `datatables-select` and `datatables-buttons` are left as upstream ships them.

## Why the stylesheet is not replaced

`vendor/datatables/datatables.min.css` stays upstream's 1.10.21 stylesheet. The Pi-hole themes are written for it: with the
1.13.11 stylesheet, selected rows, row striping and sort arrows no longer followed the themes. Both advisories are in the
JavaScript. The build still checks the stylesheet's hash, so that a change upstream makes a person check the pairing again.

## Files

The files in the table are taken unmodified from the npm registry tarballs, each verified against the registry's
`dist.integrity`. Licence: MIT.

| File | Source package | Version | SHA-256 |
| --- | --- | --- | --- |
| `datatables.net/jquery.dataTables.min.js` | `datatables.net`, `package/js/` | 1.13.11 | `a33146fad8c7228dc4dc90043e3e50d51cead8b2267aeac32b0a8f3be8a52b86` |
| `datatables.net/License.txt` | `datatables.net`, `package/` | 1.13.11 | `62b5fdd54371b4f6bd07a60dbc78b38814f49a8028213f540dc2733cad605382` |
| `datatables.net-bs/dataTables.bootstrap.min.js` | `datatables.net-bs`, `package/js/` | 1.13.11 | `2bb72b4385a4424a05d0514c5d5d308609d81214fc8b16b88e634191efe660a8` |
| `datatables.net-bs/License.txt` | `datatables.net-bs`, `package/` | 1.13.11 | `62b5fdd54371b4f6bd07a60dbc78b38814f49a8028213f540dc2733cad605382` |

Package integrity:

- `datatables.net@1.13.11`: `sha512-AE6RkMXziRaqzPcu/pl3SJXeRa6fmXQG/fVjuRESujvkzqDCYEeKTTpPMuVJSGYJpPi32WGSphVNNY1G4nSN/g==`
- `datatables.net-bs@1.13.11`: `sha512-oZeXzC2Z+pZc9Wpil6XuuwMPMfllSd+hWEauhKr8q7bTM5fGuBKzAVzSr7Tuo1OzMBZ6NkAb+HSBGCGUn5Qbhg==`

`pihole-compat.js` is ours, not part of DataTables (EUPL-1.2, SHA-256
`5ddfa3d7e0968e2a2a64b8e0e054e48eac15159780fd38d90391011e5e66da62`). It restores the "Processing..." text: 1.13 has no default
processing text and draws an animation instead, which upstream's 1.10 stylesheet cannot show, so the box was empty while a
table loaded.

Shipped file: `datatables.min.js` is the core file, the integration file and `pihole-compat.js`, concatenated in that order
with notices kept; a newline and a semicolon follow each part. Both MIT licence texts are copied to
`/usr/share/doc/pihole/licenses/`.

Renovate does not track these files and vulnerability scanners do not see them (KD-003). Advisories against DataTables have to
be watched by hand.

## Visible difference

Measured in a browser, all six themes. It comes from running 1.13 JavaScript with the 1.10 stylesheet: the arrow on a sorted
column is dimmer. 1.13 keeps the `sorting` class on a sorted header next to `sorting_asc`/`sorting_desc`, so rules for unsorted
headers reach it: opacity 0.5 to 0.2 on the default themes, 1 to 0.6 on the high-contrast themes. In `lcars` the arrow drops
from 0.6 to 0.3, is smaller, and the outline triangle of unsorted columns shows above it.

## When to delete this

Delete this directory, `scripts/replace-datatables.sh` and its step in the `Dockerfile` when the pinned `pi-hole/web` vendors
DataTables 1.11.3 or later (then also update `SOURCE.txt`, `docs/LICENSING.md` and UD-002). The build fails as soon as
either of upstream's two files changes, so that review cannot be skipped by accident.
