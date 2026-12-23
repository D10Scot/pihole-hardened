package gravdb

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/ftl"
)

const (
	locked = "GRAVITY-LOCKED"
	alive  = "GRAVITY-ALIVE"
)

// SwapResult reports a completed swap.
type SwapResult struct {
	// Held is how long writers were locked out.
	Held time.Duration
	// Warnings are failures after the new database was in place.
	Warnings []error
}

// Swap replaces the live database with the finished temporary one.
//
// ctx can cancel it until the write lock on the live database is held. From then on it runs to its end under
// the limit for locked children, so that a stop request cannot leave the swap half done.
func (u *Update) Swap(ctx context.Context) (SwapResult, error) {
	var result SwapResult
	if !u.finished {
		return result, errors.New("Swap called before Finish")
	}
	d := u.db
	// Flush now, so that the flush under the lock has little left to do.
	if err := syncPath(d.tempPath()); err != nil {
		return result, err
	}
	original, err := d.liveInfo()
	if err != nil {
		return result, fmt.Errorf("nothing was replaced: %w", err)
	}
	// A file that holds nothing, empty or without any table, is not kept when a backup replaces it: it would push out
	// a damaged file that does hold something. Asked before the lock, as the check of a large file takes long, and
	// checkBeforeRename sees to it that the file is still the same.
	nothing := original.Size() == 0
	if u.Restored != nil && !nothing {
		if nothing, _, err = u.liveIsBare(ctx); err != nil {
			return result, fmt.Errorf("nothing was replaced: reading %s: %w", d.Path(), err)
		}
	}
	var session *ftl.Session
	// No session on an empty file: opening it would create and delete a journal under the live name.
	switch {
	case original.Size() != 0:
		if session, err = u.lockLive(ctx); err != nil {
			return result, err
		}
	case u.Restored == nil:
		return result, fmt.Errorf("%s is empty, nothing was replaced", d.Path())
	}
	start := time.Now()
	if session != nil {
		defer session.Close()
	}
	held, cancel := context.WithTimeout(context.WithoutCancel(ctx), d.limits.locked)
	defer cancel()
	if err := u.replace(held, session, original, nothing); err != nil {
		return result, err
	}
	u.finished = false
	// The new database is in place; what fails from here on is only reported.
	if err := syncPath(d.dir); err != nil {
		result.Warnings = append(result.Warnings, fmt.Errorf("flushing the directory: %w", err))
	}
	if session != nil {
		session.Close()
	}
	result.Held = time.Since(start)
	// The staged copy that is not rotated in goes with the other unfinished files.
	if !u.KeepBackups {
		if err := d.rotateBackups(); err != nil {
			result.Warnings = append(result.Warnings, err)
		}
	}
	return result, nil
}

// lockLive starts a second SQLite session that holds the write lock and writes nothing. It returns no session, and no
// error, only for a restore over a damaged file that SQLite cannot even lock (not a database, or truncated), which FTL
// cannot write to either.
func (u *Update) lockLive(ctx context.Context) (*ftl.Session, error) {
	runner := u.db.runner
	runner.Lock = u.lock.file
	session, err := runner.StartSession(u.db.Path())
	if err != nil {
		return nil, err
	}
	session.Send(".bail on\n" + u.db.limits.busy + "\nBEGIN IMMEDIATE;\n.print " + locked + "\n")
	wait, cancel := context.WithTimeout(ctx, u.db.limits.lockWait)
	defer cancel()
	// The marker is a shell command, not a SELECT, which would read the schema and fail on a damaged file.
	if err := session.Expect(wait, locked); err != nil {
		session.Kill()
		if u.Damaged && u.Restored != nil && ftl.KindOf(err).Damaged() {
			return nil, nil
		}
		return nil, fmt.Errorf("locking the gravity database: %w", err)
	}
	if u.db.afterLock != nil {
		u.db.afterLock()
	}
	return session, nil
}

// replace does everything that happens under the lock, up to and including the rename.
func (u *Update) replace(ctx context.Context, session *ftl.Session, original os.FileInfo, nothing bool) error {
	d := u.db
	// A restored database did not come from the live file, and a damaged one cannot be read for changes.
	if u.Restored == nil {
		// Only with the lock held, which every swap of a live file that was copied has.
		if session != nil {
			if err := d.removeFinishedJournal(); err != nil {
				return fmt.Errorf("removing a finished journal: %w", err)
			}
		}
		if err := u.resync(ctx); err != nil {
			return err
		}
	}
	if err := syncPath(d.tempPath()); err != nil {
		return err
	}
	if d.afterResync != nil {
		d.afterResync()
	}
	if err := u.checkBeforeRename(ctx, session, original, nothing); err != nil {
		return err
	}
	if u.Restored != nil && !nothing {
		if err := d.keepDamaged(); err != nil {
			return fmt.Errorf("keeping the damaged database: %w", err)
		}
	}
	// Nothing was kept of such a file, so its journals are cleared here, as for a new database.
	if nothing {
		if err := d.setAsideJournals(d.orphanName()); err != nil {
			return fmt.Errorf("setting aside the journals of the old database: %w", err)
		}
	}
	// Only now: a run that fails before this leaves every backup where it was, to be tried again. A new database, made
	// when none could be restored, had them moved in Build.
	if u.Restored != nil {
		if err := u.keepSkipped(); err != nil {
			return err
		}
	}
	if err := os.Rename(d.tempPath(), d.Path()); err != nil {
		return fmt.Errorf("replacing the gravity database: %w", err)
	}
	return nil
}

// resync takes over what was changed while the run was busy. Upstream swaps even if this fails; we do not.
func (u *Update) resync(ctx context.Context) error {
	script, err := replacePath(u.db.resyncScript, u.db.Path())
	if err != nil {
		return err
	}
	if err := u.db.script(ctx, u.lock, u.db.tempPath(), script); err != nil {
		return fmt.Errorf("taking over changes made during the run failed, the old database was kept: %w", err)
	}
	return nil
}

func (u *Update) checkBeforeRename(ctx context.Context, session *ftl.Session, original os.FileInfo, nothing bool) error {
	d := u.db
	// A journal would be played into whatever carries the database's name after the rename.
	mustBeAbsent := []string{d.tempPath() + "-journal"}
	if u.Restored == nil {
		mustBeAbsent = append(mustBeAbsent, d.Path()+"-journal", d.Path()+"-wal")
	}
	for _, path := range mustBeAbsent {
		if found, err := exists(path); err != nil || found {
			if err == nil && path == d.Path()+"-wal" {
				return fmt.Errorf("%s exists: the gravity database is in write-ahead log mode, which is not supported; "+
					"run pihole-FTL sqlite3 %s 'PRAGMA journal_mode=DELETE' with FTL stopped", path, d.Path())
			}
			return errors.Join(err, fmt.Errorf("%s exists, the old database was kept", path))
		}
	}
	now, err := os.Lstat(d.Path())
	if err != nil || !os.SameFile(original, now) {
		return errors.Join(err, errors.New("the gravity database was replaced during the swap; it was left alone"))
	}
	// That the file holds nothing, and so is not kept, was found before the lock: it must still be as it was then.
	if nothing && (now.Size() != original.Size() || !now.ModTime().Equal(original.ModTime())) {
		return errors.New("the gravity database was written to during the swap; it was left alone")
	}
	if session == nil {
		return nil
	}
	// If the session died, so did its lock, and a write may have slipped in since the resync.
	session.Send(".print " + alive + "\n")
	if err := session.Expect(ctx, alive); err != nil {
		return fmt.Errorf("lost the lock on the gravity database: %w", err)
	}
	return nil
}

// keepDamaged gives the file about to be replaced a second name, with its journals, before it loses the first one.
// There is no moment at which the live name is missing.
func (d *DB) keepDamaged() error {
	kept := d.path("gravity.db.damaged")
	live, err := os.Lstat(d.Path())
	if err != nil {
		return err
	}
	// Already kept by an interrupted attempt: the journals beside it are this file's, moved there by that attempt.
	if !alreadyKept(kept, d.Path(), live) {
		if err := linkOrCopy(d.Path(), kept+".new"); err != nil {
			return err
		}
		// Only now that the new copy exists may the older one go. Its journals go first, so that they are never
		// beside the new one.
		for _, suffix := range journalSuffixes {
			if err := remove(kept + suffix); err != nil {
				return err
			}
		}
		if err := rename(kept+".new", kept); err != nil {
			return err
		}
	}
	if err := d.setAsideJournals(kept); err != nil {
		return err
	}
	return syncPath(d.dir)
}

// alreadyKept reports that kept is the live file, as a second name or, without hard links, as a copy.
func alreadyKept(kept, livePath string, live os.FileInfo) bool {
	old, err := regularFile(kept)
	if err != nil {
		return false
	}
	if os.SameFile(old, live) {
		return true
	}
	return old.Size() == live.Size() && sameContent(kept, livePath)
}

// link is replaced by tests to stand for a filesystem without hard links.
var link = os.Link

func linkOrCopy(src, dst string) error {
	if err := remove(dst); err != nil {
		return err
	}
	err := link(src, dst)
	if err == nil || errors.Is(err, fs.ErrExist) {
		return err
	}
	return copyFile(src, dst)
}
