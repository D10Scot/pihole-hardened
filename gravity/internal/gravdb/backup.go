package gravdb

import (
	"errors"
	"fmt"
	"os"
)

// stageBackup keeps a copy of the temporary database before any list is added to it: the user's groups, clients,
// domains and lists as they were at the start of the run.
func (u *Update) stageBackup() error {
	d := u.db
	if err := d.makeDir(d.backupDir()); err != nil {
		return fmt.Errorf("creating the backup directory: %w", err)
	}
	if err := syncPath(d.dir); err != nil {
		return err
	}
	if err := copyFile(d.tempPath(), d.newBackupPath()); err != nil {
		return fmt.Errorf("staging the backup: %w", err)
	}
	if err := d.own(d.newBackupPath()); err != nil {
		return err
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
