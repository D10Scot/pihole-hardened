package gravdb

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"
)

// defaultList is the list the official image starts with.
const defaultList = `INSERT INTO adlist (address, enabled, comment) VALUES ` +
	`('https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts', 1, 'Added during install');`

// Create builds the database if there is none, and reports whether it did. It appears under its real name complete or
// not at all. The free space reserve does not apply: it needs only a few hundred kilobytes.
func (d *DB) Create(ctx context.Context, lock *Lock) (bool, error) {
	if found, err := exists(d.Path()); err != nil || found {
		return false, err
	}
	if err := os.MkdirAll(d.tmpDir, 0o750); err != nil {
		return false, fmt.Errorf("creating the temporary directory: %w", err)
	}
	// With no live database there is nothing a leftover super-journal could still protect.
	if err := d.removeTemp(false); err != nil {
		return false, err
	}
	if err := d.buildDefault(ctx, lock); err != nil {
		return false, err
	}
	return d.publishNew(nil)
}

// buildDefault makes a complete, durable database with the default list under the temporary name.
func (d *DB) buildDefault(ctx context.Context, lock *Lock) error {
	if err := d.script(ctx, lock, d.tempPath(), d.template+"\n"+defaultList+"\n"); err != nil {
		return fmt.Errorf("creating the gravity database: %w", err)
	}
	if err := setMode(d.tempPath(), 0o664); err != nil {
		return err
	}
	return syncPath(d.tempPath())
}

// publishNew gives the temporary database the live name. over is the file that holds nothing and is to be replaced,
// nil when there must be none.
func (d *DB) publishNew(over os.FileInfo) (bool, error) {
	// Look again right before touching a journal: beside an existing database it must stay where it is.
	now, err := os.Lstat(d.Path())
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if over != nil {
			return false, nil
		}
	case err != nil:
		return false, err
	case over == nil || !os.SameFile(over, now) || now.Size() != over.Size() || !now.ModTime().Equal(over.ModTime()):
		return false, nil
	}
	// SQLite would play an old journal into the new file.
	if err := d.setAsideJournals(d.orphanName()); err != nil {
		return false, err
	}
	if err := rename(d.tempPath(), d.Path()); err != nil {
		return false, fmt.Errorf("putting the new database in place: %w", err)
	}
	return true, nil
}

func (d *DB) orphanName() string { return fmt.Sprintf("%s.orphan-%d", d.Path(), time.Now().UnixNano()) }

// journalSuffixes are the files SQLite keeps beside a database and applies to whatever carries its name.
var journalSuffixes = []string{"-journal", "-wal", "-shm"}

// setAsideJournals renames the live database's journals to go with the file called base.
func (d *DB) setAsideJournals(base string) error {
	for _, suffix := range journalSuffixes {
		found, err := exists(d.Path() + suffix)
		if err != nil {
			return err
		}
		if found {
			if err := rename(d.Path()+suffix, base+suffix); err != nil {
				return fmt.Errorf("moving %s aside: %w", d.Path()+suffix, err)
			}
		}
	}
	return nil
}
