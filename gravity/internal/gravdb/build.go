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

// ErrCopyFailed is a readable, sound live database that neither of upstream's scripts can copy. It is kept: its lists
// still block, and a backup would silently undo the user's edits.
var ErrCopyFailed = errors.New("the gravity database could not be copied; it was kept as it is")

// SkippedBackup is a backup that could not be used.
type SkippedBackup struct {
	Number int
	Err    error
	// Kept is where the file is now, when it was moved out of the rotation so that later runs cannot push it out.
	// Empty when it was left where it was.
	Kept string
}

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

// Build migrates the live database, makes the temporary database from it (or, if it is damaged, from a backup) and
// stages that copy as the next backup.
func (u *Update) Build(ctx context.Context) error {
	if err := u.prepareLive(ctx); err != nil {
		return err
	}
	if !u.Damaged {
		if err := u.copyLive(ctx); err != nil {
			return err
		}
	}
	if u.Damaged {
		if err := u.restoreOrRecreate(ctx); err != nil {
			return err
		}
	}
	if err := u.stageBackup(); err != nil {
		return err
	}
	info, err := os.Stat(u.db.tempPath())
	if err != nil {
		return err
	}
	u.bare, u.built = info.Size(), true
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
	if err != nil && isDamage(err) {
		return u.suspect(ctx, err)
	}
	return err
}

// copyLive builds the temporary database from the live file. It returns nil when it did, or when it found the file to
// be damaged, which sets Damaged.
func (u *Update) copyLive(ctx context.Context) error {
	d := u.db
	err := u.fillRetrying(ctx, d.copyScript, d.Path())
	if err == nil {
		return nil
	}
	if mustStop(err) {
		return fmt.Errorf("copying %s: %w", d.Path(), err)
	}
	clean, checkErr := u.confirmClean(ctx)
	if checkErr != nil {
		return checkErr
	}
	if !clean {
		u.Damaged = true
		return nil
	}
	// The file is sound, so the copy failed on its content: a row referring to a group that is gone, for one. The
	// resync script runs without foreign keys and takes such rows over unchanged. quick_check would not do here, it
	// passes on damaged indexes.
	switch err := u.fillRetrying(ctx, d.resyncScript, d.Path()); {
	case err == nil:
		return nil
	case mustStop(err):
		return fmt.Errorf("copying %s: %w", d.Path(), err)
	default:
		return fmt.Errorf("%w: %w", ErrCopyFailed, err)
	}
}

// An edit through the API can make a script fail with BUSY at once, without waiting: SQLite does that rather than risk
// a deadlock when a transaction that has been reading wants to write.
const copyAttempts = 5

func (u *Update) fillRetrying(ctx context.Context, script, source string) error {
	for attempt := 1; ; attempt++ {
		err := u.fill(ctx, script, source)
		if ftl.KindOf(err) != ftl.KindBusy || attempt == copyAttempts {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(u.db.limits.copyPause):
		}
	}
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
	if err := d.matchMode(d.tempPath()); err != nil {
		return err
	}
	if source == d.Path() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.limits.locked)
		defer cancel()
	}
	return d.script(ctx, u.lock, d.tempPath(), script)
}

// matchMode gives the new file the live file's mode. Its owner is whoever runs the update, which is FTL's user.
func (d *DB) matchMode(path string) error {
	info, err := os.Lstat(d.Path())
	if err != nil {
		return err
	}
	return setMode(path, info.Mode().Perm()|0o600)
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

// restoreOrRecreate replaces a damaged file by the newest usable backup. A live file that holds nothing, empty or a
// database without any table, is treated as missing when no backup exists or every one is damaged: a new database
// takes its place and the run goes on from that. A backup that could not be used for another reason may still hold the
// user's settings, and the runs after this one would rotate it away, so it stops the run instead.
func (u *Update) restoreOrRecreate(ctx context.Context) error {
	err := u.restore(ctx)
	if !errors.Is(err, ErrNoUsableDatabase) {
		return err
	}
	bare, live, bareErr := u.liveIsBare(ctx)
	if bareErr != nil {
		return bareErr
	}
	if !bare {
		return err
	}
	for _, s := range u.Skipped {
		if !errors.Is(s.Err, errUnsound) {
			return fmt.Errorf("%w; no new database was made, because backup %s may still hold your settings: %w",
				err, u.db.backupPath(s.Number), s.Err)
		}
	}
	// Before the live name holds a database again: from then on runs succeed, and rotate.
	if err := u.keepSkipped(); err != nil {
		return err
	}
	return u.recreate(ctx, live)
}

// liveIsBare reports that the live file is empty, or a sound database without any table.
func (u *Update) liveIsBare(ctx context.Context) (bool, os.FileInfo, error) {
	info, err := u.db.liveInfo()
	if err != nil || info.Size() == 0 {
		return err == nil, info, err
	}
	tables, err := u.db.query(ctx, u.lock, u.db.Path(), tableCount)
	if err == nil && tables == "0" {
		clean, err := u.integrity(ctx, u.db.Path())
		return clean, info, err
	}
	if err != nil && !isDamage(err) {
		return false, info, err
	}
	return false, info, nil
}

const tableCount = "SELECT count(*) FROM sqlite_schema WHERE type = 'table';"

// recreate puts a new database in the place of live, a file that holds nothing.
func (u *Update) recreate(ctx context.Context, live os.FileInfo) error {
	d := u.db
	// Keeping super-journals: the live file's journal may refer to one.
	if err := d.removeTemp(true); err != nil {
		return err
	}
	if err := d.buildDefault(ctx, u.lock); err != nil {
		return err
	}
	if made, err := d.publishNew(live); err != nil || !made {
		return errors.Join(err, fmt.Errorf("%s changed while a new database was being made; it was left alone", d.Path()))
	}
	u.Damaged, u.Recreated = false, true
	if err := u.copyLive(ctx); err != nil {
		return err
	}
	if u.Damaged {
		return fmt.Errorf("%w: the one just created is damaged too", ErrNoUsableDatabase)
	}
	return nil
}

// restore builds the temporary database from the newest backup that is sound. A backup that cannot be used is noted
// and the next one tried.
func (u *Update) restore(ctx context.Context) error {
	for n := 1; n <= backupCount; n++ {
		info, err := regularFile(u.db.backupPath(n))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			err = u.restoreFrom(ctx, n)
			if err != nil && endsSearch(ctx, err) {
				return fmt.Errorf("restoring backup %d: %w", n, err)
			}
		}
		if err != nil {
			u.Skipped = append(u.Skipped, SkippedBackup{Number: n, Err: err})
			continue
		}
		u.Restored = &Restore{Number: n, Time: info.ModTime()}
		return u.recordRestore(ctx)
	}
	return ErrNoUsableDatabase
}

// errUnsound is a backup that is damaged, in one of two ways. Only such a backup lets a new database be made.
var (
	errUnsound     = errors.New("the backup is damaged")
	errFailsCheck  = fmt.Errorf("%w: it fails the integrity check", errUnsound)
	errVersionless = fmt.Errorf("%w: it records no schema version", errUnsound)
)

// writing marks a failure of a step that writes, where an I/O error is not about the backup.
type writing struct{ err error }

func (w writing) Error() string { return w.err.Error() }
func (w writing) Unwrap() error { return w.err }

// endsSearch reports a failure that says nothing about one backup: a full disk, a write error, a lock, or the end of
// the run. Older backups hold older settings, so they are only tried for faults of the newer one.
func endsSearch(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return true
	}
	var exit *ftl.ExitError
	if errors.As(err, &exit) {
		var write writing
		return exit.Code < 0 || (exit.Kind == ftl.KindIO && errors.As(err, &write)) ||
			(exit.Kind.Transient() && exit.Kind != ftl.KindIO)
	}
	var read readError
	switch {
	case errors.As(err, &read), errors.Is(err, errUnsound), errors.Is(err, ErrNewerSchema), errors.Is(err, errNoVersion):
		return false
	}
	return true
}

// restoreFrom works on a private copy, because migrating and copying both write to their source.
func (u *Update) restoreFrom(ctx context.Context, n int) error {
	d := u.db
	// Outside the temporary database's names: fill deletes those.
	private := d.restorePath()
	defer func() {
		for _, suffix := range append([]string{""}, journalSuffixes...) {
			_ = remove(private + suffix)
		}
	}()
	if err := copyFile(d.backupPath(n), private); err != nil {
		return err
	}
	clean, err := u.integrity(ctx, private)
	if err != nil {
		return err
	}
	if !clean {
		return errFailsCheck
	}
	if found, err := u.hasVersion(ctx, private); err != nil {
		return err
	} else if !found {
		return errVersionless
	}
	if err := d.migrate(ctx, u.lock, private); err != nil {
		return writing{err}
	}
	if err := d.script(ctx, u.lock, private, repairs); err != nil {
		return writing{err}
	}
	err = u.fill(ctx, d.copyScript, private)
	if err != nil && !mustStop(err) {
		err = u.fill(ctx, d.resyncScript, private) // as for the live file
	}
	if err != nil {
		return writing{err}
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
