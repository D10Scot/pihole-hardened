#!/bin/sh
# Build-stage helper (UD-002). Replaces the DataTables 1.10.21 JavaScript that pi-hole/web vendors with 1.13.11, built from
# the unmodified package files in vendor-overrides/datatables/ (see the README there, including when to delete all of this).
# One small file of ours, pihole-compat.js, is added at the end of the bundle.
# Upstream's stylesheet ships unchanged: the Pi-hole themes are written for it, and both advisories are in the JavaScript.
# Fails if a committed file or upstream's vendored file is not the one this was written and tested against.
# Usage: replace-datatables.sh <override-dir> <admin-web-dir> <licence-out-dir>
set -eu
src=${1:?override dir}; admin=${2:?admin web dir}; lic=${3:?licence output dir}
dest=${admin}/vendor/datatables

fail() { echo "datatables override: $1" >&2; exit 1; }

check() { # file sha256 message
  test -f "$1" || fail "$1 is missing: $3"
  printf '%s  %s\n' "$2" "$1" | sha256sum -c - >/dev/null 2>&1 || fail "$1: $3"
}

# 1. The committed files are the ones taken from the npm packages, and ours is the one that was tested.
bad="does not match the SHA-256 of the npm package file; restore it, do not edit it"
check "${src}/datatables.net/jquery.dataTables.min.js"         a33146fad8c7228dc4dc90043e3e50d51cead8b2267aeac32b0a8f3be8a52b86 "${bad}"
check "${src}/datatables.net-bs/dataTables.bootstrap.min.js"   2bb72b4385a4424a05d0514c5d5d308609d81214fc8b16b88e634191efe660a8 "${bad}"
check "${src}/datatables.net/License.txt"                      62b5fdd54371b4f6bd07a60dbc78b38814f49a8028213f540dc2733cad605382 "${bad}"
check "${src}/datatables.net-bs/License.txt"                   62b5fdd54371b4f6bd07a60dbc78b38814f49a8028213f540dc2733cad605382 "${bad}"
check "${src}/pihole-compat.js"                                5ddfa3d7e0968e2a2a64b8e0e054e48eac15159780fd38d90391011e5e66da62 \
  "does not match its pinned SHA-256; if the change is meant, test it and update this pin"

# 2. Upstream still ships the 1.10.21 pair. If the JavaScript differs, overwriting it blind could downgrade; if the stylesheet
# differs, a person has to check it still goes with the replacement JavaScript.
changed="upstream pi-hole/web no longer ships the DataTables 1.10.21 file this was tested with; see vendor-overrides/datatables/README.md"
check "${dest}/datatables.min.js"  159bc6fb3045860e068ea8584e188c5287e93e68d072300e4bb0324c51861bd3 "${changed}"
check "${dest}/datatables.min.css" 7261da966a7253e2d00f2ea538e2249c127ec92d94b5462f369ec5f6435dc654 "${changed}"

# 3. Core, then the Bootstrap 3 integration, then our compatibility line, under upstream's file name. A newline and a
# semicolon follow each part, so a part that ends without either cannot run into the next one.
for part in datatables.net/jquery.dataTables.min.js datatables.net-bs/dataTables.bootstrap.min.js pihole-compat.js; do
  cat "${src}/${part}"
  printf '\n;\n'
done > "${dest}/datatables.min.js"

grep -q 'DataTables 1\.13\.11' "${dest}/datatables.min.js" || fail "the built datatables.min.js does not identify as 1.13.11"
grep -qF 'oLanguage.sProcessing = "Processing...";' "${dest}/datatables.min.js" \
  || fail "the built datatables.min.js lacks pihole-compat.js (the processing box would be empty)"
# No other file in the web tree carries a 1.10.x header. Stylesheets are left out on purpose: upstream's ships. A copy without
# its header would not be found.
rc=0; old=$(grep -rl 'DataTables 1\.10\.' "${admin}") || rc=$?
test "${rc}" -le 1 || fail "grep failed with status ${rc} while looking for DataTables 1.10.x under ${admin}"
old_js=$(printf '%s\n' "${old}" | grep -v '\.css$' || true)
test -z "${old_js}" || fail "DataTables 1.10.x JavaScript is still present: ${old_js}"

mkdir -p "${lic}"
install -m 0444 "${src}/datatables.net/License.txt"    "${lic}/datatables.net-MIT.txt"
install -m 0444 "${src}/datatables.net-bs/License.txt" "${lic}/datatables.net-bs-MIT.txt"
