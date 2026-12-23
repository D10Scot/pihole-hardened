package gravdb

import (
	"context"
	"errors"
	"fmt"
	"strconv"
)

// ErrNewerSchema is a database written by a newer Pi-hole.
var ErrNewerSchema = errors.New("the gravity database is newer than this version of Pi-hole understands; " +
	"nothing was changed")

// errNoVersion is a version that is not a positive number.
var errNoVersion = errors.New("the database has no usable schema version")

const versionQuery = "SELECT value FROM info WHERE property = 'version';"

func (d *DB) version(ctx context.Context, lock *Lock, path string) (int, error) {
	out, err := d.query(ctx, lock, path, versionQuery)
	if err != nil {
		return 0, fmt.Errorf("reading the schema version of %s: %w", path, err)
	}
	v, err := strconv.Atoi(out)
	if err != nil || v < 1 {
		return 0, fmt.Errorf("%w: %s", errNoVersion, path)
	}
	return v, nil
}

// migrate brings a database up to SchemaVersion, one upstream script at a time. Each script is one transaction, so a
// failed or interrupted one leaves the version it started from.
func (d *DB) migrate(ctx context.Context, lock *Lock, path string) error {
	v, err := d.version(ctx, lock, path)
	if err != nil {
		return err
	}
	if v > SchemaVersion {
		return fmt.Errorf("%w (version %d)", ErrNewerSchema, v)
	}
	for ; v < SchemaVersion; v++ {
		if err := d.scriptWithin(ctx, lock, path, d.migrations[v], d.limits.migration); err != nil {
			return fmt.Errorf("upgrading %s from version %d to %d: %w", path, v, v+1, err)
		}
		got, err := d.version(ctx, lock, path)
		if err != nil {
			return err
		}
		if got != v+1 {
			return fmt.Errorf("upgrading %s from version %d left version %d", path, v, got)
		}
	}
	return nil
}
