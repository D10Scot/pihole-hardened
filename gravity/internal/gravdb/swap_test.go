package gravdb

import (
	"bytes"
	"context"
	"errors"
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
	shortWaits(t)
	d := newDB(t, userDir(t))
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
	shortWaits(t)
	d, u, damaged := damagedUpdate(t, damagePage)
	release := holdLock(t, d.Path(), "BEGIN IMMEDIATE;")
	defer release()
	if _, err := u.Swap(bg); ftl.KindOf(err) != ftl.KindBusy {
		t.Errorf("Swap = %v, want busy", err)
	}
	if readFile(t, d.Path()) != damaged {
		t.Error("the live file changed")
	}
}

// When neither script can copy a readable file, the newest backup is used and the file is kept (R05).
func TestBothScriptsFailing(t *testing.T) {
	dir := userDir(t)
	oneBackup(t, dir, 1, userData)
	d := newDB(t, dir)
	mustSQL(t, d.Path(), "ALTER TABLE client ADD COLUMN surprise TEXT;")
	before := readFile(t, d.Path())
	u := mustUpdate(t, d)
	if u.Damaged || u.Restored == nil || u.Restored.Number != 1 {
		t.Fatalf("Damaged=%v Restored=%+v", u.Damaged, u.Restored)
	}
	if readFile(t, d.Path()+".damaged") != before {
		t.Error("the replaced database was not kept")
	}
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
