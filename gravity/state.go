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
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	res, err := a.runner().Run(ctx, ftlchild.Command{
		Args: []string{"sqlite3", "-ni", a.gravityDB(), ".timeout 30000", stateQuery},
	})
	if err != nil {
		return dbState{}, fmt.Errorf("reading the gravity database: %w", err)
	}
	version, updated, _ := strings.Cut(strings.TrimSpace(res.Stdout), "|")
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
