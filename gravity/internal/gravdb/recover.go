package gravdb

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// Update is one rebuild of the database, between Recover and Swap or Discard. It is not safe for concurrent use.
type Update struct {
	db   *DB
	lock *Lock

	// Damaged is set when the live file is empty, has no schema version, or fails the integrity check. It is then
	// never copied.
	Damaged bool
	// Restored is set when the new database was built from a backup instead of the live file.
	Restored *Restore
	// Skipped are the backups that were passed over on the way to Restored. Print them, sanitised.
	Skipped []SkippedBackup
	// Recreated is set when the live file was empty and no backup was usable, so a new database took its place.
	Recreated bool
	// KeepBackups, set before Swap, leaves the backups as they are: for a run that reached no list's server, so that
	// hours of retries without a network do not replace every backup.
	KeepBackups bool

	built, finished bool
	// bare is the size of the new database before any list, which is also that of its backup.
	bare int64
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

// recoverLive reads a real table of the live file, which makes SQLite roll back a hot journal, and decides whether
// the file is damaged.
func (u *Update) recoverLive(ctx context.Context) error {
	d := u.db
	info, err := d.liveInfo()
	if err != nil {
		return err
	}
	// SQLite would wait for ever to open a pipe in its place.
	journal := d.Path() + "-journal"
	if j, err := os.Lstat(journal); err == nil && !j.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file: remove it", journal)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// Tested before SQLite opens it: merely reading an empty database deletes the journal beside it.
	if info.Size() == 0 {
		u.Damaged = true
		return d.setAsideJournals(d.orphanName())
	}
	found, err := u.hasVersion(ctx, d.Path())
	if err != nil {
		if isDamage(err) {
			return u.suspect(ctx, err)
		}
		return fmt.Errorf("reading %s: %w", d.Path(), err)
	}
	if !found {
		u.Damaged = true
	}
	return nil
}

// hasVersion asks the schema, not the text of an error, whether a database records a schema version at all.
func (u *Update) hasVersion(ctx context.Context, path string) (bool, error) {
	for _, sql := range []string{
		"SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'info' COLLATE NOCASE;",
		"SELECT count(*) FROM info WHERE property = 'version';",
	} {
		out, err := u.db.query(ctx, u.lock, path, sql)
		if err != nil || out == "0" {
			return false, err
		}
	}
	return true, nil
}

// suspect follows SQLite calling the live file corrupt. That is not enough to replace it: a failing disk looks the
// same, and so does a trigger that raises the same words. The file counts as damaged only if every byte of it can be
// read and the full integrity check does not say ok. It returns nil when the file is damaged.
func (u *Update) suspect(ctx context.Context, cause error) error {
	if u.Damaged {
		return nil
	}
	clean, err := u.confirmClean(ctx)
	if err != nil {
		return err
	}
	if clean {
		return fmt.Errorf("SQLite reports %s as damaged but it passes the integrity check, so it was left alone: %w",
			u.db.Path(), cause)
	}
	u.Damaged = true
	return nil
}

// confirmClean reads the whole live file and then checks it. An error means that the question has no answer.
func (u *Update) confirmClean(ctx context.Context) (bool, error) {
	if err := readWhole(u.db.Path()); err != nil {
		return false, fmt.Errorf("the gravity database cannot be read: %w", err)
	}
	return u.integrity(ctx, u.db.Path())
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
