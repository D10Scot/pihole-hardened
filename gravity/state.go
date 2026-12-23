package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	ftlchild "github.com/D10Scot/pihole-hardened/gravity/internal/ftl"
	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
)

// dbState is what prepare, the first run and the scheduler need to know about the database. It is read without the
// lock: SQLite's own locking is enough to read.
type dbState struct {
	version int
	// updated is zero if no run has finished.
	updated time.Time
}

// ready is a database that FTL can use and that has been filled once.
func (s dbState) ready() bool { return s.version == gravdb.SchemaVersion && !s.updated.IsZero() }

// blockingQuery is a database that blocks something, or has no block list to block with. EXISTS stops at the first row,
// so it costs the same with millions.
const blockingQuery = `SELECT EXISTS (SELECT 1 FROM gravity)
  OR NOT EXISTS (SELECT 1 FROM adlist WHERE enabled = 1 AND type = 0);`

// filled reports whether the database is ready for FTL and its blocking is not empty. A run that could download nothing
// leaves it ready and empty, for one in a container that started before its network.
func (a *app) filled(ctx context.Context, s dbState) (bool, error) {
	if !s.ready() {
		return false, nil
	}
	out, err := a.queryDatabase(ctx, blockingQuery)
	return out == "1", err
}

// successQuery tells an update that got something from the lists' servers from one that only reused the copies: both
// write info.updated. Status 1 is updated and 2 unchanged.
const successQuery = `SELECT NOT EXISTS (SELECT 1 FROM adlist WHERE enabled = 1)
  OR EXISTS (SELECT 1 FROM adlist WHERE enabled = 1 AND status IN (1, 2));`

// lastSuccess is when the database was last updated with success, for the scheduler and its health check. It is zero
// if that cannot be told: no finished run, a time in the future, or a run that could download nothing.
func (a *app) lastSuccess(ctx context.Context) (time.Time, error) {
	s, err := a.state(ctx)
	if err != nil || !s.ready() || s.updated.After(a.clock.Now()) {
		return time.Time{}, err
	}
	out, err := a.queryDatabase(ctx, successQuery)
	if err != nil || out != "1" {
		return time.Time{}, err
	}
	return s.updated, nil
}

const stateQuery = `SELECT coalesce((SELECT value FROM info WHERE property = 'version'), 0),
  coalesce((SELECT value FROM info WHERE property = 'updated'), 0);`

func (a *app) state(ctx context.Context) (dbState, error) {
	// The shell would create a missing file, and an empty one counts as damaged.
	info, err := os.Lstat(a.gravityDB())
	if errors.Is(err, fs.ErrNotExist) {
		return dbState{}, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return dbState{}, errors.Join(err, fmt.Errorf("%s is not a regular file", a.gravityDB()))
	}
	// An empty file is a damaged one, and is not opened: reading it, SQLite deletes the journal beside it (R02).
	if info.Size() == 0 {
		return dbState{}, nil
	}
	out, err := a.queryDatabase(ctx, stateQuery)
	if err != nil {
		return dbState{}, err
	}
	version, updated, _ := strings.Cut(out, "|")
	var s dbState
	var seconds int64
	if s.version, err = strconv.Atoi(version); err == nil {
		seconds, err = strconv.ParseInt(updated, 10, 64)
	}
	if err != nil {
		return dbState{}, errors.New("the gravity database has no usable version and update time")
	}
	if seconds > 0 {
		s.updated = time.Unix(seconds, 0)
	}
	return s, nil
}

// queryDatabase runs one statement on the live database, which must exist.
func (a *app) queryDatabase(ctx context.Context, query string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	res, err := a.runner().Run(ctx, ftlchild.Command{
		Args: []string{"sqlite3", "-ni", a.gravityDB(), ".timeout 30000", query},
	})
	if err != nil {
		return "", fmt.Errorf("reading the gravity database: %w", err)
	}
	return strings.TrimSpace(res.Stdout), nil
}
