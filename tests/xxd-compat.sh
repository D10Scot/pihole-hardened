#!/bin/sh
# Developer check, run wherever vim's real xxd exists (it is not part of the CI image build): scripts/xxd.pl must produce
# byte-identical output for every invocation FTL's CMake files use. Usage: tests/xxd-compat.sh [path-to-real-xxd]
set -eu
real=${1:-xxd}
here=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d); trap 'rm -rf "${t}"' EXIT
: > "${t}/empty"; printf 'x' > "${t}/one"; head -c 24 /dev/urandom > "${t}/b24"; head -c 1000 /dev/urandom > "${t}/b1000"
fail=0
for f in empty one b24 b1000; do
  "${real}" -i < "${t}/${f}" > "${t}/r"; perl "${here}/scripts/xxd.pl" -i < "${t}/${f}" > "${t}/s"
  cmp -s "${t}/r" "${t}/s" || { echo "FAIL -i ${f}"; fail=1; }
  "${real}" -iC -n specs_x.yaml - < "${t}/${f}" > "${t}/r"; perl "${here}/scripts/xxd.pl" -iC -n specs_x.yaml - < "${t}/${f}" > "${t}/s"
  cmp -s "${t}/r" "${t}/s" || { echo "FAIL -iC -n ${f}"; fail=1; }
  "${real}" -p < "${t}/${f}" | perl "${here}/scripts/xxd.pl" -r -p | cmp -s - "${t}/${f}" || { echo "FAIL -r -p ${f}"; fail=1; }
done
if perl "${here}/scripts/xxd.pl" -u < "${t}/one" >/dev/null 2>&1; then echo "FAIL: unsupported flag -u was accepted"; fail=1; fi
[ "${fail}" -eq 0 ] && echo "xxd-compat: ok"
exit "${fail}"
