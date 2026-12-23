package gravdb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/ftl"
)

const edits = `INSERT INTO domainlist (type, domain) VALUES (1, 'added-during-run.example');
DELETE FROM domainlist WHERE domain = 'allowed.example';
UPDATE "group" SET name = 'renamed' WHERE id = 5;
INSERT INTO client (ip) VALUES ('192.0.2.99');
UPDATE adlist SET enabled = 0 WHERE type = 1;`

const liveDomains = "SELECT domain FROM gravity ORDER BY domain;"

// TestEditDuringRunSurvives (R10).
func TestEditDuringRunSurvives(t *testing.T) {
	t.Parallel()
	d := newDB(t, userDir(t))
	u := finished(t, d)
	mustSQL(t, d.Path(), edits)
	want := mustSQL(t, d.Path(), userRows)
	res, err := u.Swap(bg)
	if err != nil || len(res.Warnings) != 0 || res.Held <= 0 {
		t.Fatalf("Swap = %+v, %v", res, err)
	}
	if got := mustSQL(t, d.Path(), userRows); got != want {
		t.Errorf("edits made during the run were lost:\n%s\nwant:\n%s", got, want)
	}
	if got := mustSQL(t, d.Path(), liveDomains); got != "new.example\n||abp.example^" {
		t.Errorf("live domains = %q", got)
	}
}

// unchanged fails the test if the live file is not the file, with the content, that it was.
func unchanged(t *testing.T, d *DB) (check func()) {
	t.Helper()
	info, _ := os.Stat(d.Path())
	content := readFile(t, d.Path())
	return func() {
		t.Helper()
		now, err := os.Stat(d.Path())
		if err != nil || !os.SameFile(info, now) || readFile(t, d.Path()) != content {
			t.Errorf("the old database was not kept: %v", err)
		}
	}
}

// TestWriterWaitingOnSwapFailsLoudly (R10): an API write that waits for the lock must not vanish into the old file.
func TestWriterWaitingOnSwapFailsLoudly(t *testing.T) {
	d := newDB(t, userDir(t))
	u := finished(t, d)
	var out bytes.Buffer
	writer := exec.Command(ftlBinary, "sqlite3", "-ni", d.Path(), ".timeout 30000",
		"INSERT INTO domainlist (type, domain) VALUES (1, 'waiting.example');")
	writer.Stdout, writer.Stderr = &out, &out
	d.afterResync = func() {
		if err := writer.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(700 * time.Millisecond) // long enough for it to open the file and find it locked
	}
	if _, err := u.Swap(bg); err != nil {
		t.Fatal(err)
	}
	err := writer.Wait()
	if err == nil {
		t.Fatal("a write made during the swap reported success; it is lost unless the lock held it back")
	}
	if !strings.Contains(out.String(), "attempt to write a readonly database") {
		t.Errorf("writer said %q", out.String())
	}
}

// replaceLive puts a different file, with one more domain, where the live one is.
func replaceLive(t *testing.T, d *DB) {
	t.Helper()
	other := d.path("imported.db")
	copyTo(t, d.Path(), other)
	mustSQL(t, other, "INSERT INTO domainlist (type, domain) VALUES (1, 'imported.example');")
	if err := os.Rename(other, d.Path()); err != nil {
		t.Fatal(err)
	}
}

// TestTeleporterStyleReplaceDuringRun (R10).
func TestTeleporterStyleReplaceDuringRun(t *testing.T) {
	t.Parallel()
	const imported = "SELECT count(*) FROM domainlist WHERE domain = 'imported.example';"
	t.Run("before the lock", func(t *testing.T) {
		d := newDB(t, userDir(t))
		u := finished(t, d)
		replaceLive(t, d)
		if _, err := u.Swap(bg); err != nil {
			t.Fatal(err)
		}
		if mustSQL(t, d.Path(), imported) != "1" {
			t.Error("the imported database's content was lost")
		}
	})
	t.Run("under the lock", func(t *testing.T) {
		d := newDB(t, userDir(t))
		u := finished(t, d)
		d.afterResync = func() { replaceLive(t, d) }
		if _, err := u.Swap(bg); err == nil {
			t.Error("Swap replaced a file it had not read")
		}
		if mustSQL(t, d.Path(), imported) != "1" {
			t.Error("the imported database was overwritten")
		}
	})
}

// TestResyncFailureKeepsOld (R10): upstream swaps regardless; we must not.
func TestResyncFailureKeepsOld(t *testing.T) {
	t.Parallel()
	d := newDB(t, userDir(t))
	u := finished(t, d)
	mustSQL(t, d.Path(), "ALTER TABLE adlist ADD COLUMN surprise TEXT;")
	check := unchanged(t, d)
	if _, err := u.Swap(bg); err == nil {
		t.Error("Swap succeeded although the resync failed")
	}
	check()
}

func TestSwapRefusesJournals(t *testing.T) {
	t.Parallel()
	for name, path := range map[string]func(*DB) string{
		"live journal":      func(d *DB) string { return d.Path() + "-journal" },
		"live wal":          func(d *DB) string { return d.Path() + "-wal" },
		"temporary journal": func(d *DB) string { return d.tempPath() + "-journal" },
	} {
		t.Run(name, func(t *testing.T) {
			d := newDB(t, userDir(t))
			u := finished(t, d)
			check := unchanged(t, d)
			d.afterResync = func() { writeFile(t, path(d), "\x00stray") }
			if _, err := u.Swap(bg); err == nil || !strings.Contains(err.Error(), "exists") {
				t.Errorf("Swap with a %s: %v", name, err)
			}
			d.afterResync = nil
			os.Remove(path(d))
			check()
		})
	}
}

// TestLostLockAbortsSwap: without the session there is no lock, and a write may already have happened.
func TestLostLockAbortsSwap(t *testing.T) {
	t.Parallel()
	d := newDB(t, userDir(t))
	u := finished(t, d)
	check := unchanged(t, d)
	d.afterResync = func() {
		sessions := processes("sqlite3", d.Path())
		if len(sessions) != 1 {
			t.Fatalf("want the one lock session, found %v", sessions)
		}
		_ = syscall.Kill(sessions[0], syscall.SIGKILL)
		waitFor(t, "the session to die", func() bool { return len(processes("sqlite3", d.Path())) == 0 })
	}
	if _, err := u.Swap(bg); err == nil {
		t.Error("Swap went on without its lock")
	}
	check()
}

func TestSwapWaitsForNoOneForever(t *testing.T) {
	t.Parallel()
	d := newDB(t, userDir(t))
	shortWaits(d)
	u := finished(t, d)
	check := unchanged(t, d)
	release := holdLock(t, d.Path(), "BEGIN IMMEDIATE;")
	defer release()
	_, err := u.Swap(bg)
	if ftl.KindOf(err) != ftl.KindBusy {
		t.Errorf("Swap against a held lock: %v, want busy", err)
	}
	check()
	if left := processes("sqlite3", d.Path()); len(left) != 1 {
		t.Errorf("sessions left behind: %v", left)
	}
}

// TestSwapFinishesAfterCancel (R10, R14, R23): cancel works until the lock is taken, and not after.
func TestSwapFinishesAfterCancel(t *testing.T) {
	t.Parallel()
	t.Run("after the lock", func(t *testing.T) {
		d := newDB(t, userDir(t))
		u := finished(t, d)
		ctx, cancel := context.WithCancel(bg)
		d.afterLock = cancel
		if _, err := u.Swap(ctx); err != nil {
			t.Errorf("a begun swap was abandoned: %v", err)
		}
	})
	t.Run("before", func(t *testing.T) {
		d := newDB(t, userDir(t))
		u := finished(t, d)
		check := unchanged(t, d)
		ctx, cancel := context.WithCancel(bg)
		cancel()
		if _, err := u.Swap(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("Swap = %v, want cancelled", err)
		}
		check()
	})
}

// damagedUpdate is a finished restore over a damaged live file that still has a journal.
func damagedUpdate(t *testing.T, damage func(*testing.T, string)) (*DB, *Update, string) {
	t.Helper()
	dir := userDir(t)
	oneBackup(t, dir, 1, userData)
	d := newDB(t, dir)
	damage(t, d.Path())
	writeFile(t, d.Path()+"-journal", "\x00the damaged file's journal")
	writeFile(t, d.Path()+".damaged", "an older damaged database")
	writeFile(t, d.Path()+".damaged-wal", "its log")
	content := readFile(t, d.Path())
	return d, finished(t, d), content
}

// TestDamagedFileIsKept (R10), with and without hard links.
func TestDamagedFileIsKept(t *testing.T) {
	for name, linker := range map[string]func(string, string) error{
		"hard link": os.Link,
		"copy":      func(string, string) error { return syscall.EPERM },
	} {
		t.Run(name, func(t *testing.T) {
			old := link
			link = linker
			defer func() { link = old }()
			d, u, damaged := damagedUpdate(t, damageHeader)
			if _, err := u.Swap(bg); err != nil {
				t.Fatal(err)
			}
			if readFile(t, d.Path()+".damaged") != damaged {
				t.Error("gravity.db.damaged is not the damaged file")
			}
			if readFile(t, d.Path()+".damaged-journal") != "\x00the damaged file's journal" {
				t.Error("its journal was not moved alongside")
			}
			for _, gone := range []string{d.Path() + "-journal", d.Path() + ".damaged-wal", d.Path() + ".damaged.new"} {
				if present(gone) {
					t.Errorf("%s is left", filepath.Base(gone))
				}
			}
			if mustSQL(t, d.Path(), "PRAGMA integrity_check;") != "ok" {
				t.Error("the new database is not sound")
			}
		})
	}
}

// A second attempt after a kill between keeping the file and replacing it must not lose the kept journal.
func TestKeepDamagedTwice(t *testing.T) {
	t.Parallel()
	d := newDB(t, t.TempDir())
	writeFile(t, d.Path(), "damaged")
	writeFile(t, d.Path()+"-journal", "journal")
	for range 2 {
		if err := d.keepDamaged(); err != nil {
			t.Fatal(err)
		}
	}
	if readFile(t, d.Path()+".damaged-journal") != "journal" || present(d.Path()+".damaged.new") {
		t.Error("the second attempt lost the journal or left a file")
	}
}

// Without hard links the kept file is a copy; a retry must still recognise it.
func TestKeepDamagedTwiceWithoutLinks(t *testing.T) {
	old := link
	link = func(string, string) error { return syscall.EPERM }
	defer func() { link = old }()
	TestKeepDamagedTwice(t)
}

// An older damaged file's journal must never end up beside a newer one.
func TestKeepDamagedReplacesOlder(t *testing.T) {
	t.Parallel()
	d := newDB(t, t.TempDir())
	writeFile(t, d.Path(), "damaged now")
	writeFile(t, d.Path()+".damaged", "damaged before")
	writeFile(t, d.Path()+".damaged-journal", "old journal")
	if err := d.keepDamaged(); err != nil {
		t.Fatal(err)
	}
	if readFile(t, d.Path()+".damaged") != "damaged now" || present(d.Path()+".damaged-journal") {
		t.Error("the older damaged file or its journal is still there")
	}
}

// A damaged file that SQLite can still lock is locked: a busy one is not replaced.
func TestDamagedSwapTakesTheLock(t *testing.T) {
	t.Parallel()
	d, u, damaged := damagedUpdate(t, damagePage)
	shortWaits(d)
	release := holdLock(t, d.Path(), "BEGIN IMMEDIATE;")
	defer release()
	if _, err := u.Swap(bg); ftl.KindOf(err) != ftl.KindBusy {
		t.Errorf("Swap = %v, want busy", err)
	}
	if readFile(t, d.Path()) != damaged {
		t.Error("the live file changed")
	}
}

// When neither script can copy a sound file it is kept: a backup would silently undo the user's edits (R05).
func TestBothScriptsFailing(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	oneBackup(t, dir, 1, userData)
	d := newDB(t, dir)
	mustSQL(t, d.Path(), "ALTER TABLE client ADD COLUMN surprise TEXT;")
	if err := refused(t, dir); !errors.Is(err, ErrCopyFailed) {
		t.Errorf("err = %v, want ErrCopyFailed", err)
	}
}

// TestTruncatedLiveIsRestored (R10): SQLite cannot even lock such a file, and neither can FTL.
func TestTruncatedLiveIsRestored(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	oneBackup(t, dir, 1, userData)
	d := newDB(t, dir)
	info, _ := os.Stat(d.Path())
	if err := os.Truncate(d.Path(), info.Size()/2/4096*4096); err != nil {
		t.Fatal(err)
	}
	if out, err := trySQL(d.Path(), "BEGIN IMMEDIATE;"); err == nil {
		t.Fatalf("the fixture can be locked: %s", out)
	}
	truncated := readFile(t, d.Path())
	u := mustUpdate(t, d)
	if u.Restored == nil || mustSQL(t, d.Path(), "PRAGMA integrity_check;") != "ok" {
		t.Fatalf("not restored: %+v", u.Restored)
	}
	if readFile(t, d.Path()+".damaged") != truncated {
		t.Error("the truncated file was not kept")
	}
}

// Nothing holds a lock on an empty file, so a journal that turns up beside it has to be cleared at the rename.
func TestJournalBesideEmptyLiveAtSwap(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	oneBackup(t, dir, 1, userData)
	d := newDB(t, dir)
	writeFile(t, d.Path(), "")
	u := finished(t, d)
	d.afterResync = func() { writeFile(t, d.Path()+"-journal", "late journal") }
	if _, err := u.Swap(bg); err != nil {
		t.Fatal(err)
	}
	kept, _ := filepath.Glob(d.Path() + ".orphan-*-journal")
	if present(d.Path()+"-journal") || len(kept) != 1 {
		t.Errorf("a journal was left beside the restored database, kept aside: %v", kept)
	}
}

// The session inherits the run lock like every child, so that no second run starts while it can still hold the
// database.
func TestSessionHoldsRunLock(t *testing.T) {
	d := newDB(t, userDir(t))
	u := finished(t, d)
	lockFile, holders := d.path("gravity.lock"), 0
	d.afterLock = func() {
		links, _ := filepath.Glob("/proc/[0-9]*/fd/*")
		for _, link := range links {
			if target, _ := os.Readlink(link); target == lockFile &&
				!strings.HasPrefix(link, fmt.Sprintf("/proc/%d/", os.Getpid())) {
				holders++
			}
		}
	}
	if _, err := u.Swap(bg); err != nil {
		t.Fatal(err)
	}
	if holders == 0 {
		t.Error("the lock session does not hold the run lock")
	}
}

// TestWriterBeforeLock (R10): what commits while Swap waits for the lock must be in the new database.
func TestWriterBeforeLock(t *testing.T) {
	d := newDB(t, userDir(t))
	u := finished(t, d)
	writer, err := ftl.Runner{Binary: ftlBinary}.StartSession(d.Path())
	if err != nil {
		t.Fatal(err)
	}
	writer.Send(".bail on\nBEGIN IMMEDIATE;\nINSERT INTO domainlist (type, domain) VALUES (1, 'late.example');\n" +
		".print held\n")
	if err := writer.Expect(bg, "held"); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(700 * time.Millisecond)
		writer.Send("COMMIT;\n")
		writer.Close()
	}()
	_, err = u.Swap(bg)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if mustSQL(t, d.Path(), "SELECT count(*) FROM domainlist WHERE domain = 'late.example';") != "1" {
		t.Error("an acknowledged edit was lost: was the resync run before the lock was held?")
	}
}

// TestFinishedJournalIsRemoved (R10): a journal SQLite has finished with must not stop every update.
func TestFinishedJournalIsRemoved(t *testing.T) {
	t.Parallel()
	for name, journal := range map[string]string{"empty": "", "zeroed header": "\x00\x00\x00old"} {
		t.Run(name, func(t *testing.T) {
			d := newDB(t, userDir(t))
			u := finished(t, d)
			writeFile(t, d.Path()+"-journal", journal)
			if _, err := u.Swap(bg); err != nil {
				t.Fatal(err)
			}
			if present(d.Path() + "-journal") {
				t.Error("the journal is still there")
			}
		})
	}
}

func TestOtherJournalsStay(t *testing.T) {
	t.Parallel()
	for name, put := range map[string]func(*testing.T, *DB){
		"with content": func(t *testing.T, d *DB) { writeFile(t, d.Path()+"-journal", "not finished") },
		"symbolic link": func(t *testing.T, d *DB) {
			writeFile(t, d.path("elsewhere"), "")
			if err := os.Symlink(d.path("elsewhere"), d.Path()+"-journal"); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDB(t, userDir(t))
			u := finished(t, d)
			check := unchanged(t, d)
			d.afterLock = func() { put(t, d) }
			if _, err := u.Swap(bg); err == nil || !strings.Contains(err.Error(), "-journal exists") {
				t.Errorf("Swap = %v", err)
			}
			if !present(d.Path() + "-journal") {
				t.Error("the journal was removed")
			}
			os.Remove(d.Path() + "-journal")
			check()
		})
	}
}

// Without the lock a journal may belong to a transaction that is about to start, so it stays.
func TestJournalStaysWithoutTheLock(t *testing.T) {
	t.Parallel()
	d := newDB(t, userDir(t))
	shortWaits(d)
	u := finished(t, d)
	defer holdLock(t, d.Path(), "BEGIN IMMEDIATE;")()
	writeFile(t, d.Path()+"-journal", "")
	if _, err := u.Swap(bg); err == nil {
		t.Fatal("Swap went ahead beside another writer")
	}
	if !present(d.Path() + "-journal") {
		t.Error("a journal was removed without holding the lock")
	}
}

func TestWALModeIsNamed(t *testing.T) {
	t.Parallel()
	d := newDB(t, userDir(t))
	mustSQL(t, d.Path(), "PRAGMA journal_mode=WAL;")
	_, _, err := update(d, listContent)
	if err == nil || !strings.Contains(err.Error(), "write-ahead log mode") {
		t.Errorf("err = %v, want the cause named", err)
	}
}

func TestSymlinkedDatabaseSaysWhatToDo(t *testing.T) {
	t.Parallel()
	d := newDB(t, t.TempDir())
	target := filepath.Join(t.TempDir(), "real.db")
	mustSQL(t, target, script(t, "gravity.db.sql"))
	if err := os.Symlink(target, d.Path()); err != nil {
		t.Fatal(err)
	}
	_, _, err := update(d, listContent)
	if err == nil || !strings.Contains(err.Error(), "symbolic link") || !strings.Contains(err.Error(), "mount") {
		t.Errorf("err = %v", err)
	}
}

const forever = "\nSELECT count(*) FROM (WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c) SELECT i FROM c);\n"

// TestHangingChildIsKilled (R14): a child that hangs while the live file is locked is killed, after 1 minute, or after
// 10 if it is a schema migration or the integrity check. Each case sets the other limit out of reach, so using the wrong one shows.
func TestHangingChildIsKilled(t *testing.T) {
	t.Parallel()
	if defaultLimits.locked != time.Minute || defaultLimits.long != 10*time.Minute {
		t.Errorf("limits %v and %v, want 1m and 10m", defaultLimits.locked, defaultLimits.long)
	}
	within := func(t *testing.T, what func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- what() }()
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("err = %v, want the deadline", err)
			}
		case <-time.After(time.Minute):
			t.Fatal("the hanging child was not killed")
		}
	}
	// Long enough for the other children of a loaded machine.
	others := func(d *DB) *DB {
		d.limits.locked, d.limits.long = 3*time.Second, time.Hour
		return d
	}
	t.Run("resync under the swap lock", func(t *testing.T) {
		t.Parallel()
		d := newDB(t, userDir(t))
		u := finished(t, d)
		others(d)
		check := unchanged(t, d)
		d.resyncScript = "ATTACH DATABASE '/etc/pihole/gravity.db' AS OLD;" + forever
		within(t, func() error { _, err := u.Swap(bg); return err })
		check()
		mustSQL(t, d.Path(), "INSERT INTO domainlist (type, domain) VALUES (1, 'after.example');")
	})
	t.Run("copy", func(t *testing.T) {
		t.Parallel()
		d := others(newDB(t, userDir(t)))
		d.copyScript = "ATTACH DATABASE '/etc/pihole/gravity.db' AS OLD;" + forever
		u, err := d.Recover(bg, lockDB(t, d))
		if err != nil {
			t.Fatal(err)
		}
		within(t, func() error { return u.Build(bg) })
	})
	t.Run("repairs", func(t *testing.T) {
		t.Parallel()
		d := others(newDB(t, userDir(t)))
		// A trigger that never ends, set off by the orphan the repairs delete.
		mustSQL(t, d.Path(), `PRAGMA foreign_keys=OFF; INSERT INTO client_by_group VALUES (999, 0);
			CREATE VIEW forever AS WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c) SELECT i FROM c;
			CREATE TRIGGER hang BEFORE DELETE ON client_by_group BEGIN SELECT count(*) FROM forever; END;`)
		u, err := d.Recover(bg, lockDB(t, d))
		if err != nil {
			t.Fatal(err)
		}
		within(t, func() error { return u.Build(bg) })
	})
	// A migration that is killed all the same leaves the last version it completed, and the next run goes on from there.
	t.Run("migration", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		live := filepath.Join(dir, "gravity.db")
		atVersion(t, live, 18)
		d := newDB(t, dir)
		d.limits.locked, d.limits.long = time.Hour, 3*time.Second
		d.migrations[19] = "BEGIN IMMEDIATE;\nUPDATE info SET value = '99' WHERE property = 'version';" + forever
		lock := lockDB(t, d)
		u, err := d.Recover(bg, lock)
		if err != nil {
			t.Fatal(err)
		}
		within(t, func() error { return u.Build(bg) })
		if got := mustSQL(t, live, versionQuery); got != "19" {
			t.Fatalf("version %s after the kill, want 19, the last one completed", got)
		}
		lock.Close()
		next := newDB(t, dir)
		next.migrations[18] = "SELECT * FROM the_completed_step_ran_again;"
		mustUpdate(t, next)
		if got := mustSQL(t, live, versionQuery); got != itoa(SchemaVersion) {
			t.Errorf("version %s after the next run, want %d", got, SchemaVersion)
		}
	})
}

// --- kill at every step ---------------------------------------------------------

func cloneDir(t *testing.T, base string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(base)); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestKillAtEachStep (R02, R10): kill a whole run, or one of its children, at every write, flush, rename, unlink and
// link. The live name always holds a database, never beside an old journal, and the next run finds nothing missing.
func TestKillAtEachStep(t *testing.T) {
	t.Parallel()
	base := userDir(t)
	want := mustSQL(t, filepath.Join(base, "gravity.db"), userRows)
	for _, set := range killSets[:4] {
		t.Run(set, func(t *testing.T) {
			t.Parallel()
			var before os.FileInfo
			killEachStep(t, "run", set, func() string {
				dir := cloneDir(t, base)
				before, _ = os.Stat(filepath.Join(dir, "gravity.db"))
				return dir
			}, func(dir string, n int) {
				d := newDB(t, dir)
				now, err := os.Lstat(d.Path())
				if err != nil {
					t.Fatalf("no gravity.db: %v", err)
				}
				if !os.SameFile(before, now) {
					for _, suffix := range journalSuffixes[:2] {
						if present(d.Path() + suffix) {
							t.Errorf("the new database sits beside an old %s", suffix)
						}
					}
				}
				lock := lockDB(t, d)
				if _, err := d.Recover(bg, lock); err != nil {
					t.Fatalf("the next run cannot start: %v", err)
				}
				got := mustSQL(t, d.Path(), "PRAGMA integrity_check; "+userRows)
				if got != "ok\n"+want {
					t.Errorf("after recovery:\n%s", got)
				}
				if names := mustSQL(t, d.Path(), liveDomains); names != "old.example" &&
					names != "new.example\n||abp.example^\nallow.example" && names != "new.example\n||abp.example^" {
					t.Errorf("neither the old nor the new domains: %q", names)
				}
				if _, _, err := updateLocked(d, lock, listContent); err != nil {
					t.Fatalf("the next run: %v", err)
				}
				if got := mustSQL(t, d.Path(), userRows); got != want {
					t.Errorf("after the next run:\n%s", got)
				}
			})
		})
	}
}

// TestKillAtEachStepOfRestore is the same for the path that replaces a damaged file.
func TestKillAtEachStepOfRestore(t *testing.T) {
	t.Parallel()
	base := userDir(t)
	oneBackup(t, base, 1, userData)
	live := filepath.Join(base, "gravity.db")
	want := mustSQL(t, live, userRows)
	damageHeader(t, live)
	damaged := readFile(t, live)
	for _, set := range []string{"fsync,fdatasync", "?rename,?renameat,?renameat2", "?unlink,unlinkat", "?link,linkat"} {
		t.Run(set, func(t *testing.T) {
			t.Parallel()
			killEachStep(t, "run", set, func() string { return cloneDir(t, base) }, func(dir string, n int) {
				d := newDB(t, dir)
				if !present(d.Path()) {
					t.Fatal("no gravity.db")
				}
				replaced := readFile(t, d.Path()) != damaged
				if replaced && readFile(t, d.Path()+".damaged") != damaged {
					t.Error("the damaged file was replaced without being kept")
				}
				mustUpdate(t, d)
				if got := mustSQL(t, d.Path(), userRows); got != want {
					t.Errorf("after the next run:\n%s", got)
				}
				if readFile(t, d.Path()+".damaged") != damaged {
					t.Error("gravity.db.damaged lost the damaged content")
				}
			})
		})
	}
}
