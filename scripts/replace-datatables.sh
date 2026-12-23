#!/bin/sh
# Build-stage helper (UD-002). Replaces the DataTables 1.10.21 JavaScript that pi-hole/web vendors with 1.13.11, built from
# the unmodified package files in vendor-overrides/datatables/ (see the README there, including when to delete all of this).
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

# 1. The committed files are the ones taken from the npm packages.
bad="does not match the SHA-256 of the npm package file; restore it, do not edit it"
check "${src}/datatables.net/jquery.dataTables.min.js"         a33146fad8c7228dc4dc90043e3e50d51cead8b2267aeac32b0a8f3be8a52b86 "${bad}"
check "${src}/datatables.net-bs/dataTables.bootstrap.min.js"   2bb72b4385a4424a05d0514c5d5d308609d81214fc8b16b88e634191efe660a8 "${bad}"

# 2. Upstream still ships the 1.10.21 pair. If the JavaScript differs, overwriting it blind could downgrade; if the stylesheet
# differs, a person has to check it still goes with the replacement JavaScript.
changed="upstream pi-hole/web no longer ships the DataTables 1.10.21 file this was tested with; see vendor-overrides/datatables/README.md"
check "${dest}/datatables.min.js"  159bc6fb3045860e068ea8584e188c5287e93e68d072300e4bb0324c51861bd3 "${changed}"
check "${dest}/datatables.min.css" 7261da966a7253e2d00f2ea538e2249c127ec92d94b5462f369ec5f6435dc654 "${changed}"

# 3. Core first, then the Bootstrap 3 integration, under upstream's file name.
cat "${src}/datatables.net/jquery.dataTables.min.js" "${src}/datatables.net-bs/dataTables.bootstrap.min.js" > "${dest}/datatables.min.js"

grep -q 'DataTables 1\.13\.11' "${dest}/datatables.min.js" || fail "the built datatables.min.js does not identify as 1.13.11"
# No second 1.10.x copy of the JavaScript anywhere in the web tree. Stylesheets are left out on purpose: upstream's ships.
rc=0; old=$(grep -rl 'DataTables 1\.10\.' "${admin}") || rc=$?
test "${rc}" -le 1 || fail "grep failed with status ${rc} while looking for DataTables 1.10.x under ${admin}"
old_js=$(printf '%s\n' "${old}" | grep -E '\.[cm]?js$' || true)
test -z "${old_js}" || fail "DataTables 1.10.x JavaScript is still present: ${old_js}"

mkdir -p "${lic}"
install -m 0444 "${src}/datatables.net/License.txt"    "${lic}/datatables.net-MIT.txt"
install -m 0444 "${src}/datatables.net-bs/License.txt" "${lic}/datatables.net-bs-MIT.txt"
