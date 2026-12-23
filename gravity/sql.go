package main

import "embed"

// sqlFiles holds upstream's scripts. The directory sql/ is not committed: it is generated from the pinned pi-hole clone
// by scripts/gravity-sql.sh, which the image build runs. If the compiler reports
// "pattern sql: no matching files found", run
//
//	scripts/gravity-sql.sh <clone of pi-hole/pi-hole at CORE_VERSION> gravity/sql
//
//go:embed sql
var sqlFiles embed.FS
