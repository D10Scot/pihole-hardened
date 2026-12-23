#!/bin/sh
# Build-stage helper (UD-002). Replaces the DataTables 1.10.21 files that pi-hole/web vendors with 1.13.11, built from the
# unmodified package files in vendor-overrides/datatables/ (see the README there, including when to delete all of this).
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
check "${src}/datatables.net-bs/dataTables.bootstrap.min.css"  4a37819cc069d16496eb91ca955d431dc5191584c7852cbfacb7ca4468572ac1 "${bad}"

# 2. Upstream still ships the 1.10.21 files being replaced. If not, a person has to look: overwriting blind could downgrade.
changed="upstream pi-hole/web no longer ships the DataTables 1.10.21 file this replaces; see vendor-overrides/datatables/README.md"
check "${dest}/datatables.min.js"  159bc6fb3045860e068ea8584e188c5287e93e68d072300e4bb0324c51861bd3 "${changed}"
check "${dest}/datatables.min.css" 7261da966a7253e2d00f2ea538e2249c127ec92d94b5462f369ec5f6435dc654 "${changed}"

# 3. Core first, then the Bootstrap 3 integration; the stylesheet is the integration's alone. Upstream's file names are kept.
cat "${src}/datatables.net/jquery.dataTables.min.js" "${src}/datatables.net-bs/dataTables.bootstrap.min.js" > "${dest}/datatables.min.js"
cat "${src}/datatables.net-bs/dataTables.bootstrap.min.css" > "${dest}/datatables.min.css"

grep -q 'DataTables 1\.13\.11' "${dest}/datatables.min.js" || fail "the built datatables.min.js does not identify as 1.13.11"
rc=0; grep -rq 'DataTables 1\.10\.' "${admin}" || rc=$?
test "${rc}" -eq 1 || fail "a DataTables 1.10.x notice is still present under ${admin} (or grep failed, status ${rc})"

mkdir -p "${lic}"
install -m 0444 "${src}/datatables.net/License.txt"    "${lic}/datatables.net-MIT.txt"
install -m 0444 "${src}/datatables.net-bs/License.txt" "${lic}/datatables.net-bs-MIT.txt"
