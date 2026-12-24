#!/bin/sh
# Build-stage helper (STANDARD 9.1 dependency notices). Collects the licence texts and version facts of everything that is
# compiled into pihole-FTL or /usr/local/bin/pihole or shipped under /var/www/html/admin, into the directory given as $1. Fails if any expected
# notice is missing, so a layout change upstream breaks the build instead of silently dropping a notice.
# Usage: collect-notices.sh <ftl-src> <web-src> <out-dir> <core-src> <goroot>
set -eu
ftl=${1:?ftl source dir}; web=${2:?web source dir}; out=${3:?output dir}
core=${4:?pi-hole core source dir}; goroot=${5:?Go root}
mkdir -p "${out}"

need() { test -s "$1" || { echo "collect-notices: missing or empty: $1" >&2; exit 1; }; }

# Whole licence files shipped in the upstream trees.
install -m 0444 "${ftl}/LICENSE"                         "${out}/FTL-EUPL-1.2.txt"
install -m 0444 "${web}/LICENSE"                         "${out}/web-EUPL-1.2.txt"
install -m 0444 "${web}/vendor/LICENSE"                  "${out}/web-vendor-LICENSE.txt"
install -m 0444 "${ftl}/src/dnsmasq/COPYING-v3"          "${out}/dnsmasq-GPL-3.0.txt"
install -m 0444 "${ftl}/src/tre-regex/LICENSE"           "${out}/tre-regex-LICENSE.txt"
install -m 0444 "${ftl}/src/config/tomlc17/LICENSE"      "${out}/tomlc17-LICENSE.txt"

# gravity/ is a port of core's gravity.sh and is compiled with the Go standard library and runtime (BSD-3-Clause).
need "${core}/LICENSE"
install -m 0444 "${core}/LICENSE"                        "${out}/core-EUPL-1.2.txt"
# Alpine's Go package leaves out GOROOT/LICENSE. The copy beside the vendored golang.org/x/net, which net/http compiles in,
# is the same text byte for byte.
golic="${goroot}/src/vendor/golang.org/x/net/LICENSE"
need "${golic}"
grep -q 'Copyright 2009 The Go Authors' "${golic}" || { echo "collect-notices: ${golic} is not the Go licence" >&2; exit 1; }
install -m 0444 "${golic}"                               "${out}/Go-BSD-3-Clause.txt"

# Parts of the Go standard library that are linked into /usr/local/bin/pihole carry notices of their own, beside the Go
# licence. Each is cut from the source of the toolchain that compiled it, and a release that moves one stops the build.
cut_go() { # file, first line's pattern, last line's pattern, outfile
  need "${goroot}/src/$1"
  awk -v first="$2" -v last="$3" '$0 ~ first { p = 1 } p { print } p && $0 ~ last { found = 1; exit } END { exit !found }' \
    "${goroot}/src/$1" > "${out}/$4" || { echo "collect-notices: the notice in Go's $1 was not found" >&2; exit 1; }
}
cut_go runtime/memmove_amd64.s 'Derived from Inferno' 'THE SOFTWARE[.]$' Go-memmove-Inferno-MIT.txt
cut_go math/log.go 'Copyright .C. 1993 by Sun' 'is preserved[.]' Go-math-SunPro.txt
cut_go crypto/internal/fips140/edwards25519/scalar.go 'fiat-crypto code comes under' 'POSSIBILITY OF SUCH DAMAGE' \
  Go-fiat-crypto.txt

# Notices that live only in a source-file header comment. Each is cut from the first line to the end of the licence text
# and must contain the permission grant.
cut_header() { # file unused outfile
  awk '{ print } /Permission is hereby granted/ { seen = 1 } seen && /SOFTWARE\.[ \t\r]*$/ { exit }' "$1" > "$3"
  grep -q 'Permission is hereby granted' "$3" || { echo "collect-notices: no permission grant cut from $1" >&2; exit 1; }
}
cut_header "${ftl}/src/webserver/civetweb/civetweb.c" - "${out}/civetweb-MIT.txt"
cut_header "${ftl}/src/webserver/cJSON/cJSON.c"       - "${out}/cJSON-MIT.txt"
cut_header "${ftl}/src/zip/miniz/miniz.c"             - "${out}/miniz-MIT.txt"
awk '/^\* Copyright \(C\) 1994-/ { p = 1 } p { print } p && /OTHER DEALINGS IN THE SOFTWARE/ { exit }' "${ftl}/src/lua/lua.h" > "${out}/lua-MIT.txt"
grep -q 'Permission is hereby granted' "${out}/lua-MIT.txt" || { echo "collect-notices: no Lua licence in lua.h" >&2; exit 1; }
awk '/inspect\._LICENSE = \[\[/ { p = 1 } p { print } p && /\]\]/ { exit }' "${ftl}/src/lua/scripts/inspect.lua" > "${out}/inspect.lua-MIT.txt"
grep -q 'Permission is hereby granted' "${out}/inspect.lua-MIT.txt" || { echo "collect-notices: no inspect.lua licence" >&2; exit 1; }
# SQLite carries a blessing instead of a licence (public domain).
awk '/^\*\* The author disclaims copyright/ { p = 1 } p { print } p && /May you share freely/ { exit }' "${ftl}/src/database/sqlite3.c" > "${out}/sqlite-blessing.txt"
need "${out}/sqlite-blessing.txt"
for f in "${out}"/*; do need "${f}"; done

# Versions of what is compiled in, read from the sources at build time.
{
  echo "pihole-FTL source components (read from the tree at build time)"
  echo "dnsmasq fork: $(sed -n 's/^set(DNSMASQ_VERSION \(.*\))$/\1/p' "${ftl}/CMakeLists.txt")"
  echo "sqlite: $(sed -n 's/^#define SQLITE_VERSION *"\(.*\)"/\1/p' "${ftl}/src/database/sqlite3.h")"
  echo "lua: $(sed -n 's/^#define LUA_VERSION_MAJOR_N[[:space:]]*\([0-9]*\)/\1/p' "${ftl}/src/lua/lua.h").$(sed -n 's/^#define LUA_VERSION_MINOR_N[[:space:]]*\([0-9]*\)/\1/p' "${ftl}/src/lua/lua.h").$(sed -n 's/^#define LUA_VERSION_RELEASE_N[[:space:]]*\([0-9]*\)/\1/p' "${ftl}/src/lua/lua.h")"
  echo "civetweb: $(sed -n 's/^#define CIVETWEB_VERSION *"\(.*\)"/\1/p' "${ftl}/src/webserver/civetweb/civetweb.h")"
} > "${out}/components.txt"
grep -q 'dnsmasq fork: pi-hole' "${out}/components.txt" || { echo "collect-notices: dnsmasq version not found" >&2; exit 1; }
