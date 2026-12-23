package gravdb

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// Update is one rebuild of the database, between Recover and Swap or Discard. It is not safe for concurrent use.
type Update struct {
	db   *DB
	lock *Lock

	// Damaged is set when SQLite says the live file is bad. It is then only ever read as a backup of last resort.
	Damaged bool
	// Restored is set when the new database was built from a backup instead of the live file.
	Restored *Restore

	built, finished bool
}

// Recover rolls back whatever an interrupted run left in the live file, and only then deletes its temporary files.
//
// The order matters: upstream's copy script can write to the live file, and SQLite then commits both files through a
// super-journal named after the temporary one. Without that super-journal SQLite takes the live journal for a
// finished one and keeps the half-written pages. The live journal itself is never deleted here.
func (d *DB) Recover(ctx context.Context, lock *Lock) (*Update, error) {
	if err := os.MkdirAll(d.tmpDir, 0o750); err != nil {
		return nil, fmt.Errorf("creating the temporary directory: %w", err)
	}
	u := &Update{db: d, lock: lock}
	if err := u.recoverThenClean(ctx); err != nil {
		return nil, err
	}
	return u, d.removeStaged()
}

// recoverThenClean is the only way temporary database files are deleted while a live database exists.
func (u *Update) recoverThenClean(ctx context.Context) error {
	if err := u.recoverLive(ctx); err != nil {
		return err
	}
	return u.db.removeTemp(u.Damaged)
}

// recoverLive reads a real table of the live file, which makes SQLite roll back a hot journal.
func (u *Update) recoverLive(ctx context.Context) error {
	_, err := u.db.query(ctx, u.lock, u.db.Path(), "SELECT count(*) FROM sqlite_schema;")
	if err != nil && !u.damagedBy(err) {
		return fmt.Errorf("reading %s: %w", u.db.Path(), err)
	}
	return nil
}

// damagedBy marks the live file as damaged if err says so. Nothing else does.
func (u *Update) damagedBy(err error) bool {
	if !isDamage(err) {
		return false
	}
	u.Damaged = true
	return true
}

// superJournal marks the name SQLite gives the file that ties the two journals of one commit together.
const superJournal = "-mj"

// removeTemp deletes the temporary database, its journals and super-journals. Beside a damaged live file the
// super-journals stay: the damage may be a passing read error (SQLite reports EIO as corruption), and the live
// journal is worth nothing without them.
func (d *DB) removeTemp(damaged bool) error {
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if damaged && strings.Contains(e.Name(), superJournal) {
			continue
		}
		if strings.HasPrefix(e.Name(), "gravity.db_temp") {
			if err := remove(d.path(e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// removeStaged deletes what a run makes beside the temporary database: the staged backup and the private copy of a
// restore, with its journals.
func (d *DB) removeStaged() error {
	restore := d.restorePath()
	for _, path := range []string{d.newBackupPath(), restore, restore + "-journal", restore + "-wal", restore + "-shm"} {
		if err := remove(path); err != nil {
			return err
		}
	}
	return nil
}

// Discard removes the unfinished database after a failed or abandoned run. It is safe after Swap too.
func (u *Update) Discard(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if err := u.recoverThenClean(ctx); err != nil {
		return err
	}
	return u.db.removeStaged()
}
