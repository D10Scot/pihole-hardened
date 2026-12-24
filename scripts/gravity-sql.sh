#!/bin/sh
# Puts upstream's SQL scripts where gravity/ embeds them from. The directory is not committed: it is made from the pinned
# pi-hole/pi-hole clone, by the image build or by hand before building or testing gravity/.
# Usage: gravity-sql.sh <core-clone> <out-dir>     (in this repository the out-dir is gravity/sql)
set -eu
core=${1:?pi-hole clone}; out=${2:?output dir, normally gravity/sql}
rm -rf "${out}"
mkdir -p "${out}/migrations"
for name in gravity.db.sql gravity_copy.sql gravity_resync.sql; do
  cp "${core}/advanced/Templates/${name}" "${out}/${name}"
done
from=1
while [ "${from}" -le 20 ]; do
  name="${from}_to_$((from + 1)).sql"
  cp "${core}/advanced/Scripts/database_migration/gravity/${name}" "${out}/migrations/${name}"
  from=$((from + 1))
done
