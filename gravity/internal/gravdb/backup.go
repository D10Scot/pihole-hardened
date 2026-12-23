package gravdb

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// skippedKept bounds the unusable backups that are kept, so that they cannot fill the volume.
const skippedKept = 2

func (d *DB) skippedPath(n int) string {
	return filepath.Join(d.backupDir(), fmt.Sprintf("gravity.db.skipped.%d", n))
}

// keepSkipped moves the newest backups that were passed over out of the rotation, as skipped.1 (the newest) and on.
// They may hold settings that nothing else does, and each successful run would move them nearer to deletion. A run that
// stops instead leaves them where they are, so that the next one stops too.
func (u *Update) keepSkipped() error {
	d := u.db
	var move []int // indexes into u.Skipped, which is newest first
	for i, s := range u.Skipped {
		info, err := os.Lstat(d.backupPath(s.Number))
		if err == nil && info.Mode().IsRegular() && info.Size() > 0 && len(move) < skippedKept {
			move = append(move, i)
		}
	}
	if len(move) == 0 {
		return nil
	}
	// Make room among those kept by earlier runs; what falls off the end is overwritten.
	for n := skippedKept - len(move); n >= 1; n-- {
		err := os.Rename(d.skippedPath(n), d.skippedPath(n+len(move)))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("keeping the unusable backups: %w", err)
		}
	}
	// The newest first: a run killed between two moves then leaves the other in the rotation, and the next run shifts
	// the one already here out of its way instead of overwriting it.
	for i, at := range move {
		s, n := &u.Skipped[at], i+1
		if err := os.Rename(d.backupPath(s.Number), d.skippedPath(n)); err != nil {
			return fmt.Errorf("keeping backup %d: %w", s.Number, err)
		}
		s.Kept = d.skippedPath(n)
	}
	return syncPath(d.backupDir())
}

// stageBackup keeps a copy of the temporary database before any list is added to it: the user's groups, clients,
// domains and lists as they were at the start of the run.
func (u *Update) stageBackup() error {
	d := u.db
	if err := os.MkdirAll(d.backupDir(), 0o750); err != nil {
		return fmt.Errorf("creating the backup directory: %w", err)
	}
	if err := syncPath(d.dir); err != nil {
		return err
	}
	if err := copyFile(d.tempPath(), d.newBackupPath()); err != nil {
		return fmt.Errorf("staging the backup: %w", err)
	}
	return syncPath(d.backupDir())
}

// rotateBackups makes the staged copy backup 1. It runs only after a successful swap, so failed runs cannot push the
// good backups out.
func (d *DB) rotateBackups() error {
	for n := backupCount - 1; n >= 1; n-- {
		err := os.Rename(d.backupPath(n), d.backupPath(n+1))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("rotating backup %d: %w", n, err)
		}
	}
	return rename(d.newBackupPath(), d.backupPath(1))
}
