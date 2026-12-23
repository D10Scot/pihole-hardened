package gravdb

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/ftl"
)

// TestCopyDoesNotWriteLiveFile (R04): with the orphans gone first, upstream's copy script leaves the live file alone.
func TestCopyDoesNotWriteLiveFile(t *testing.T) {
	dir := userDir(t)
	live := filepath.Join(dir, "gravity.db")
	mustSQL(t, live, orphanData)
	d := newDB(t, dir)
	u, err := d.Recover(bg, lockDB(t, d))
	if err != nil {
		t.Fatal(err)
	}
	if err := u.prepareLive(bg); err != nil {
		t.Fatal(err)
	}
	if got := mustSQL(t, live, countOrphans); got != "0" {
		t.Errorf("orphans left after R04: %s", got)
	}

	// Run the copy as Build does, but under strace.
	mustSQL(t, d.tempPath(), script(t, "gravity.db.sql"))
	copySQL, _ := replacePath(d.copyScript, live)
	trace := filepath.Join(t.TempDir(), "trace")
	cmd := exec.Command(straceBinary, "-f", "-y", "-o", trace, "-e", "trace=openat,pwrite64,pwritev2",
		ftlBinary, "sqlite3", "-ni", d.tempPath())
	cmd.Stdin = strings.NewReader(copySQL)
	if ok, out := traced(t, cmd); !ok {
		t.Fatalf("copy failed: %s", out)
	}
	for _, line := range strings.Split(readFile(t, trace), "\n") {
		if strings.Contains(line, "pwrite") && strings.Contains(line, "<"+live+">") {
			t.Fatalf("the copy script wrote to the live file: %.120s", line)
		}
		if strings.Contains(line, `"`+live+`-journal"`) && strings.Contains(line, "O_CREAT") {
			t.Fatalf("the copy script made a journal for the live file: %.120s", line)
		}
	}
}

func TestEntriesOfMissingGroupsStay(t *testing.T) {
	dir := userDir(t)
	live := filepath.Join(dir, "gravity.db")
	mustSQL(t, live, "PRAGMA foreign_keys=OFF; INSERT INTO domainlist_by_group VALUES (1, 77);")
	mustUpdate(t, newDB(t, dir))
	if got := mustSQL(t, live, "SELECT count(*) FROM domainlist_by_group WHERE group_id = 77;"); got != "1" {
		t.Errorf("the assignment to a missing group was dropped; the entry may now apply to everyone")
	}
}

func oneBackup(t *testing.T, dir string, n int, sql string) string {
	t.Helper()
	backups := filepath.Join(dir, "gravity_backups")
	if err := os.MkdirAll(backups, 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(backups, fmt.Sprintf("gravity.db.%d", n))
	mustSQL(t, path, script(t, "gravity.db.sql"))
	mustSQL(t, path, sql)
	return path
}

// TestForeignKeyViolationKeepsLiveData (R05): the copy script fails on such a row, and no backup may be used for it.
func TestForeignKeyViolationKeepsLiveData(t *testing.T) {
	dir := userDir(t)
	live := filepath.Join(dir, "gravity.db")
	mustSQL(t, live, "PRAGMA foreign_keys=OFF; INSERT INTO adlist_by_group VALUES (1, 77);")
	oneBackup(t, dir, 1, "INSERT INTO domainlist (type, domain) VALUES (1, 'stale.example');")
	before := mustSQL(t, live, userRows)
	u := mustUpdate(t, newDB(t, dir))
	if u.Restored != nil || u.Damaged {
		t.Errorf("a backup was used although the live file is readable: %+v", u.Restored)
	}
	if got := mustSQL(t, live, userRows); got != before {
		t.Errorf("the user's rows changed:\n%s\nwant:\n%s", got, before)
	}
}

func damagePage(t *testing.T, path string) {
	t.Helper()
	mustSQL(t, path, `WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<4000)
		INSERT INTO domainlist (type, domain) SELECT 1, 'filler'||i||'.example' FROM c;`)
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, _ := f.Stat()
	junk := make([]byte, 3*4096)
	for i := range junk {
		junk[i] = byte(i*7 + 3)
	}
	if _, err := f.WriteAt(junk, info.Size()/2/4096*4096); err != nil {
		t.Fatal(err)
	}
	if out, err := trySQL(path, "PRAGMA integrity_check;"); err == nil && out == "ok" {
		t.Fatal("the damage did not take")
	}
}

func damageHeader(t *testing.T, path string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt([]byte(strings.Repeat("garbage!", 16)), 0); err != nil {
		t.Fatal(err)
	}
}

// TestDamagedLiveRestoresNewestGoodBackup (R05, R10). Backup 1 is junk, backup 2 is an old layout, 3 is older.
func TestDamagedLiveRestoresNewestGoodBackup(t *testing.T) {
	for name, damage := range map[string]func(*testing.T, string){"page": damagePage, "header": damageHeader} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := userDir(t)
			live := filepath.Join(dir, "gravity.db")
			backups := filepath.Join(dir, "gravity_backups")
			os.MkdirAll(backups, 0o750)
			writeFile(t, filepath.Join(backups, "gravity.db.1"), "this is not a database, and longer than a header")
			atVersion(t, filepath.Join(backups, "gravity.db.2"), 18)
			oneBackup(t, dir, 3, "INSERT INTO domainlist (type, domain) VALUES (1, 'oldest.example');")
			second := filepath.Join(backups, "gravity.db.2")
			when := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
			os.Chtimes(second, when, when)
			backupBefore := readFile(t, second)
			damage(t, live)
			damaged := readFile(t, live)

			u := mustUpdate(t, newDB(t, dir))
			if !u.Damaged || u.Restored == nil || u.Restored.Number != 2 {
				t.Fatalf("Damaged=%v Restored=%+v, want backup 2", u.Damaged, u.Restored)
			}
			got := mustSQL(t, live, `SELECT domain FROM domainlist WHERE type = 1;
				SELECT value FROM info WHERE property = 'gravity_restored'; PRAGMA integrity_check;`)
			if want := "denied.example\n2026-03-04 05:06:07 UTC\nok"; got != want {
				t.Errorf("restored database:\n%s\nwant:\n%s", got, want)
			}
			if readFile(t, live+".damaged") != damaged {
				t.Error("gravity.db.damaged is not the damaged file")
			}
			if readFile(t, filepath.Join(backups, "gravity.db.3")) != backupBefore {
				t.Error("the backup that was restored was changed")
			}
			if present(filepath.Join(dir, "gravity.db.restore")) {
				t.Error("the private copy was left behind")
			}
		})
	}
}

// TestNoBackupKeepsLive (R05).
func TestNoBackupKeepsLive(t *testing.T) {
	dir := userDir(t)
	live := filepath.Join(dir, "gravity.db")
	damageHeader(t, live)
	before := readFile(t, live)
	_, _, err := update(newDB(t, dir), listContent)
	if !errors.Is(err, ErrNoUsableDatabase) {
		t.Fatalf("err = %v, want ErrNoUsableDatabase", err)
	}
	if readFile(t, live) != before {
		t.Error("the live file was changed")
	}
}

// TestUnknownFailureAborts: what SQLite does not call damage is never treated as damage.
func TestUnknownFailureAborts(t *testing.T) {
	dir := t.TempDir()
	live := writeFile(t, filepath.Join(dir, "gravity.db"), "")
	oneBackup(t, dir, 1, userData)
	_, u, err := update(newDB(t, dir), listContent)
	if err == nil || u.Damaged || u.Restored != nil {
		t.Fatalf("err=%v Damaged=%v Restored=%v, want a plain failure", err, u.Damaged, u.Restored)
	}
	if readFile(t, live) != "" {
		t.Error("the live file was changed")
	}
}

// A verdict of damage can come from a passing read error, so what a hot journal depends on stays.
func TestDamagedLiveKeepsSuperJournal(t *testing.T) {
	dir := userDir(t)
	d := newDB(t, dir)
	super := writeFile(t, d.tempPath()+"-mj0123456789", "super-journal")
	plain := writeFile(t, d.tempPath(), "leftover")
	damageHeader(t, d.Path())
	u, err := d.Recover(bg, lockDB(t, d))
	if err != nil || !u.Damaged {
		t.Fatalf("Recover = %+v, %v", u, err)
	}
	if !present(super) || present(plain) {
		t.Error("want the super-journal kept and the temporary database deleted")
	}
}

// The database directory goes into upstream's scripts as an SQL string.
func TestDirectoryWithQuote(t *testing.T) {
	dir := filepath.Join(t.TempDir(), `it's a "dir" ${x}`)
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	mustSQL(t, filepath.Join(dir, "gravity.db"), script(t, "gravity.db.sql"))
	mustSQL(t, filepath.Join(dir, "gravity.db"), userData)
	mustUpdate(t, newDB(t, dir))
	if got := mustSQL(t, filepath.Join(dir, "gravity.db"), liveDomains); got != "new.example\n||abp.example^" {
		t.Errorf("live domains = %q", got)
	}
}

func TestScriptPathMustOccurOnce(t *testing.T) {
	const attach = "ATTACH DATABASE '/etc/pihole/gravity.db' AS OLD;"
	got, err := replacePath(attach, "/a'b/gravity.db")
	if err != nil || got != "ATTACH DATABASE '/a''b/gravity.db' AS OLD;" {
		t.Errorf("replacePath = %q, %v", got, err)
	}
	for _, script := range []string{"SELECT 1;", attach + attach, attach + " -- /etc/pihole/gravity.db",
		`ATTACH DATABASE "/etc/pihole/gravity.db" AS OLD;`} {
		if _, err := replacePath(script, "/x"); err == nil {
			t.Errorf("accepted %q", script)
		}
	}
}

// TestBusyLiveAborts (R02): a locked database is neither damaged nor safe to clean up after.
func TestBusyLiveAborts(t *testing.T) {
	shortWaits(t)
	dir := userDir(t)
	d := newDB(t, dir)
	leftover := writeFile(t, d.tempPath()+"-mj0123456", "a super-journal")
	release := holdLock(t, d.Path(), "BEGIN EXCLUSIVE;")
	defer release()
	_, err := d.Recover(bg, lockDB(t, d))
	if ftl.KindOf(err) != ftl.KindBusy {
		t.Fatalf("err = %v, want busy", err)
	}
	if !present(leftover) {
		t.Error("temporary files were deleted although the live file could not be recovered")
	}
}

func shortWaits(t *testing.T) {
	oldBusy, oldWait := busyTimeout, lockWait
	busyTimeout, lockWait = ".timeout 200", 5*time.Second
	t.Cleanup(func() { busyTimeout, lockWait = oldBusy, oldWait })
}

// holdLock keeps a transaction open in another process until release is called.
func holdLock(t *testing.T, db, begin string) (release func()) {
	t.Helper()
	s, err := ftl.Runner{Binary: ftlBinary}.StartSession(db)
	if err != nil {
		t.Fatal(err)
	}
	s.Send(".bail on\n" + begin + "\n.print held\n")
	if err := s.Expect(bg, "held"); err != nil {
		t.Fatal(err)
	}
	return s.Close
}

// TestBackupRotation (R06).
func TestBackupRotation(t *testing.T) {
	dir := userDir(t)
	d := newDB(t, dir)
	backup := func(n int) string {
		out, _ := trySQL(d.backupPath(n), "SELECT domain FROM domainlist WHERE type = 1 AND domain LIKE 'run%';")
		return out
	}
	for run := 1; run <= 12; run++ {
		mustSQL(t, d.Path(), fmt.Sprintf(`DELETE FROM domainlist WHERE domain LIKE 'run%%';
			INSERT INTO domainlist (type, domain) VALUES (1, 'run%d');`, run))
		mustUpdate(t, d)
	}
	for n := 1; n <= backupCount; n++ {
		if got, want := backup(n), fmt.Sprintf("run%d", 13-n); got != want {
			t.Errorf("backup %d holds %q, want %q", n, got, want)
		}
	}
	if present(d.backupPath(11)) || present(d.newBackupPath()) {
		t.Error("more than ten backups, or a staged one, left behind")
	}
	if got := mustSQL(t, d.backupPath(1), "SELECT count(*) FROM gravity;"); got != "0" {
		t.Errorf("the backup holds %s downloaded names; it is taken before the lists are added", got)
	}

	// A run whose swap fails must not move any slot.
	before := []string{backup(1), backup(2), backup(10)}
	mustSQL(t, d.Path(), "UPDATE domainlist SET domain = 'run99' WHERE domain LIKE 'run%';")
	u := finished(t, d)
	mustSQL(t, d.Path(), "ALTER TABLE adlist ADD COLUMN surprise TEXT;")
	if _, err := u.Swap(bg); err == nil {
		t.Fatal("the swap should have failed")
	}
	if err := u.Discard(bg); err != nil {
		t.Fatal(err)
	}
	after := []string{backup(1), backup(2), backup(10)}
	if fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("a failed swap changed backups 1, 2, 10 from %v to %v: rotated before the swap?", before, after)
	}
	if present(d.tempPath()) || present(d.newBackupPath()) {
		t.Error("Discard left files behind")
	}
}
