package gravdb

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/ftl"
)

// cleanupTimeout bounds work that has to happen although the run was cancelled.
const cleanupTimeout = 2 * time.Minute

// ErrNoUsableDatabase means that neither the live file nor any backup could be copied. The live file is kept.
var ErrNoUsableDatabase = errors.New("the gravity database cannot be copied and no backup is usable; it was kept as it is")

// Restore says which backup the new database came from.
type Restore struct {
	Number int
	Time   time.Time
}

// repairs readies an upgraded database for upstream's scripts.
//
// It deletes the group rows of entries that are gone, so that the copy script has nothing to delete from the live
// file. Rows whose group is missing stay: without them the entry would apply to every client.
//
// It also fills the client dates that upstream's migration to version 11 leaves empty. The copy script replaces them
// with defaults, but the resync script does not, so every swap would fail on them. Nothing is written if all is well.
const repairs = `BEGIN IMMEDIATE;
DELETE FROM domainlist_by_group WHERE domainlist_id NOT IN (SELECT id FROM domainlist);
DELETE FROM adlist_by_group WHERE adlist_id NOT IN (SELECT id FROM adlist);
DELETE FROM client_by_group WHERE client_id NOT IN (SELECT id FROM client);
UPDATE client SET date_added = coalesce(date_added, cast(strftime('%s', 'now') as int)),
  date_modified = coalesce(date_modified, cast(strftime('%s', 'now') as int))
  WHERE date_added IS NULL OR date_modified IS NULL;
COMMIT;
`

// Build migrates the live database, makes the temporary database from it (or from a backup) and stages that copy as
// the next backup.
func (u *Update) Build(ctx context.Context) error {
	if err := u.prepareLive(ctx); err != nil {
		return err
	}
	copied := false
	if !u.Damaged {
		var err error
		if copied, err = u.copyLive(ctx); err != nil {
			return err
		}
	}
	if !copied {
		if err := u.restore(ctx); err != nil {
			return err
		}
	}
	if err := u.stageBackup(); err != nil {
		return err
	}
	u.built = true
	return nil
}

// prepareLive is the only change a run makes to the live file before the swap.
func (u *Update) prepareLive(ctx context.Context) error {
	if u.Damaged {
		return nil
	}
	d := u.db
	err := d.migrate(ctx, u.lock, d.Path())
	if err == nil {
		err = d.script(ctx, u.lock, d.Path(), repairs)
		if err != nil {
			err = fmt.Errorf("repairing the database: %w", err)
		}
	}
	if err != nil && !u.damagedBy(err) {
		return err
	}
	return nil
}

// copyLive builds the temporary database from the live file. It reports false, without an error, when only a backup
// can help.
func (u *Update) copyLive(ctx context.Context) (bool, error) {
	d := u.db
	copyErr := u.fill(ctx, d.copyScript, d.Path())
	if copyErr == nil {
		return true, nil
	}
	if mustStop(copyErr) {
		return false, fmt.Errorf("copying %s: %w", d.Path(), copyErr)
	}
	clean, err := u.integrity(ctx, d.Path())
	if err != nil {
		return false, err
	}
	if !clean {
		u.Damaged = true
		return false, nil
	}
	// The file is sound, so the copy failed on its content: a row referring to a group that is gone, for one. The
	// resync script runs without foreign keys and takes such rows over unchanged. quick_check would not do here, it
	// passes on damaged indexes.
	err = u.fill(ctx, d.resyncScript, d.Path())
	if err == nil {
		return true, nil
	}
	if mustStop(err) {
		return false, fmt.Errorf("copying %s: %w", d.Path(), err)
	}
	u.damagedBy(err)
	return false, nil
}

// fill makes a new temporary database from the template and runs one of upstream's scripts on it against source.
func (u *Update) fill(ctx context.Context, script, source string) error {
	d := u.db
	script, err := replacePath(script, source)
	if err != nil {
		return err
	}
	if _, err := regularFile(source); err != nil {
		return err // ATTACH would create an empty database here
	}
	if err := u.recoverThenClean(ctx); err != nil {
		return err
	}
	if err := d.script(ctx, u.lock, d.tempPath(), d.template); err != nil {
		return fmt.Errorf("preparing the new database: %w", err)
	}
	if err := d.matchOwner(d.tempPath()); err != nil {
		return err
	}
	return d.script(ctx, u.lock, d.tempPath(), script)
}

// matchOwner gives the new file the live file's mode and, where we are allowed to, its owner.
func (d *DB) matchOwner(path string) error {
	info, err := os.Lstat(d.Path())
	if err != nil {
		return err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if err := os.Chown(path, int(st.Uid), int(st.Gid)); err != nil && !errors.Is(err, fs.ErrPermission) {
			return err
		}
	}
	return os.Chmod(path, info.Mode().Perm()|0o600)
}

// integrity reports whether the full integrity check is clean. An error means the question could not be answered.
func (u *Update) integrity(ctx context.Context, path string) (bool, error) {
	res, err := u.db.shell(ctx, u.lock, path, 0, "PRAGMA integrity_check;")
	switch {
	case err == nil:
		return res.Stdout == "ok\n" && res.Stderr == "", nil
	case isDamage(err):
		return false, nil
	}
	return false, fmt.Errorf("checking %s: %w", path, err)
}

func isDamage(err error) bool { return ftl.KindOf(err).Damaged() }

// mustStop reports a failure that says nothing about the file being copied: a lock, the disk, or a child that did not
// run to its own end.
func mustStop(err error) bool {
	var exit *ftl.ExitError
	if !errors.As(err, &exit) {
		return true
	}
	return exit.Code < 0 || exit.Kind.Transient()
}

// restore builds the temporary database from the newest backup that is sound.
func (u *Update) restore(ctx context.Context) error {
	for n := 1; n <= backupCount; n++ {
		info, err := regularFile(u.db.backupPath(n))
		if err != nil {
			continue
		}
		ok, err := u.restoreFrom(ctx, n)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		u.Restored = &Restore{Number: n, Time: info.ModTime()}
		return u.recordRestore(ctx)
	}
	return ErrNoUsableDatabase
}

// restoreFrom works on a private copy, because migrating and copying both write to their source.
func (u *Update) restoreFrom(ctx context.Context, n int) (bool, error) {
	d := u.db
	// Outside the temporary database's names: fill deletes those.
	private := d.restorePath()
	defer func() {
		for _, suffix := range append([]string{""}, journalSuffixes...) {
			_ = remove(private + suffix)
		}
	}()
	if err := copyFile(d.backupPath(n), private); err != nil {
		return false, fmt.Errorf("copying backup %d: %w", n, err)
	}
	clean, err := u.integrity(ctx, private)
	if err != nil || !clean {
		return false, abortOnly(err)
	}
	if err := d.migrate(ctx, u.lock, private); err != nil {
		return false, abortOnly(err)
	}
	if err := d.script(ctx, u.lock, private, repairs); err != nil {
		return false, abortOnly(err)
	}
	err = u.fill(ctx, d.copyScript, private)
	if err != nil && !mustStop(err) {
		err = u.fill(ctx, d.resyncScript, private) // as for the live file
	}
	if err != nil {
		return false, abortOnly(err)
	}
	return true, nil
}

// abortOnly passes on a failure that would hit every backup alike; anything else is about this backup.
func abortOnly(err error) error {
	var exit *ftl.ExitError
	if errors.As(err, &exit) && mustStop(err) {
		return err
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}

func (u *Update) recordRestore(ctx context.Context) error {
	// Formatted from a time, in UTC, so nothing outside the digits and punctuation below reaches the SQL.
	stamp := u.Restored.Time.UTC().Format("2006-01-02 15:04:05 UTC")
	if strings.ContainsAny(stamp, `'"\`) {
		return fmt.Errorf("unexpected characters in the time %q", stamp)
	}
	return u.db.script(ctx, u.lock, u.db.tempPath(),
		"INSERT OR REPLACE INTO info (property, value) VALUES ('gravity_restored', '"+stamp+"');")
}
