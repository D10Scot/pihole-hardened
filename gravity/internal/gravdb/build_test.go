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
	t.Parallel()
	dir := userDir(t)
	live := filepath.Join(dir, "gravity.db")
	mustSQL(t, live, orphanData)
	mustSQL(t, live, `PRAGMA foreign_keys=OFF; INSERT INTO adlist_by_group VALUES (998, 0);
		INSERT INTO client_by_group VALUES (999, 0);`)
	d := newDB(t, dir)
	u, err := d.Recover(bg, lockDB(t, d))
	if err != nil {
		t.Fatal(err)
	}
	if err := u.prepareLive(bg); err != nil {
		t.Fatal(err)
	}
	const others = `SELECT count(*) FROM adlist_by_group WHERE adlist_id = 998;
		SELECT count(*) FROM client_by_group WHERE client_id = 999;`
	if got := mustSQL(t, live, countOrphans+others); got != "0\n0\n0" {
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

// TestUnknownFailureAborts: what is not shown to be damage is never treated as damage.
func TestUnknownFailureAborts(t *testing.T) {
	t.Parallel()
	for name, sql := range map[string]string{
		"version that is not a number": "UPDATE info SET value = 'x' WHERE property = 'version';",
		"a trigger that refuses": `PRAGMA foreign_keys=OFF; INSERT INTO client_by_group VALUES (999, 0);
			CREATE TRIGGER no BEFORE DELETE ON client_by_group BEGIN SELECT RAISE(ABORT, 'no'); END;`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := userDir(t)
			oneBackup(t, dir, 1, userData)
			mustSQL(t, filepath.Join(dir, "gravity.db"), sql)
			refused(t, dir)
		})
	}
}

// refused runs an update that has to fail while leaving the live file alone.
func refused(t *testing.T, dir string) error {
	t.Helper()
	live := filepath.Join(dir, "gravity.db")
	before := readFile(t, live)
	_, u, err := update(newDB(t, dir), listContent)
	if err == nil || (u != nil && (u.Damaged || u.Restored != nil)) {
		t.Fatalf("err=%v, update=%+v, want a plain failure", err, u)
	}
	if readFile(t, live) != before || present(live+".damaged") {
		t.Error("the live file was changed or replaced")
	}
	return err
}

// A trigger can raise the very words SQLite uses for corruption. The integrity check does not believe it.
func TestTriggerFakingCorruptionAborts(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	oneBackup(t, dir, 1, "INSERT INTO domainlist (type, domain) VALUES (1, 'stale.example');")
	mustSQL(t, filepath.Join(dir, "gravity.db"), `PRAGMA foreign_keys=OFF; INSERT INTO client_by_group VALUES (999, 0);
		CREATE TRIGGER evil BEFORE DELETE ON client_by_group
		BEGIN SELECT RAISE(ABORT, 'database disk image is malformed'); END;`)
	if err := refused(t, dir); !strings.Contains(err.Error(), "passes the integrity check") {
		t.Errorf("err = %v", err)
	}
}

// A lock met while confirming damage says nothing about the file: abort.
func TestBusySuspectAborts(t *testing.T) {
	t.Parallel()
	d := newDB(t, userDir(t))
	shortWaits(d)
	u, err := d.Recover(bg, lockDB(t, d))
	if err != nil {
		t.Fatal(err)
	}
	defer holdLock(t, d.Path(), "BEGIN EXCLUSIVE;")()
	err = u.suspect(bg, errors.New("database disk image is malformed"))
	if ftl.KindOf(err) != ftl.KindBusy || u.Damaged {
		t.Errorf("err=%v Damaged=%v, want busy and undamaged", err, u.Damaged)
	}
}

// A backup that is not a file is passed over like any other unusable one.
func TestBackupThatIsNoFileIsSkipped(t *testing.T) {
	t.Parallel()
	dir, live := twoBackups(t)
	first := filepath.Join(dir, "gravity_backups", "gravity.db.1")
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(first, 0o750); err != nil {
		t.Fatal(err)
	}
	u := mustUpdate(t, newDB(t, dir))
	if got := mustSQL(t, live, newerMarker); got != "from2.example" || len(u.Skipped) != 1 {
		t.Errorf("restored %q, skipped %+v", got, u.Skipped)
	}
}

// The same when it is SQLite that meets the full disk, or cannot write.
func TestFullDiskSeenBySQLiteEndsTheSearch(t *testing.T) {
	t.Parallel()
	for _, errno := range []string{"ENOSPC", "EIO"} {
		t.Run(errno, func(t *testing.T) {
			dir, live := twoBackups(t)
			before := readFile(t, live)
			// musl writes with pwritev2.
			ok, out := underStrace(t, dir, filepath.Join(dir, "gravity.db_temp"), "pwrite64,pwritev2", errno)
			if ok || !strings.Contains(out, "restoring backup 1") || readFile(t, live) != before {
				t.Errorf("ok=%v, want the run to stop at backup 1: %s", ok, out)
			}
		})
	}
}

// TestNoSchemaVersionIsDamage (R02): asked of the schema, not read from an error text.
func TestNoSchemaVersionIsDamage(t *testing.T) {
	t.Parallel()
	for name, sql := range map[string]string{
		"no info table":  "DROP TABLE info;",
		"no version row": "DELETE FROM info WHERE property = 'version';",
	} {
		t.Run(name, func(t *testing.T) {
			dir := userDir(t)
			oneBackup(t, dir, 1, userData)
			mustSQL(t, filepath.Join(dir, "gravity.db"), sql)
			u := mustUpdate(t, newDB(t, dir))
			if !u.Damaged || u.Restored == nil {
				t.Errorf("Damaged=%v Restored=%v", u.Damaged, u.Restored)
			}
		})
	}
}

// TestEmptyLiveIsRestored (R02, R10): journal set aside before SQLite sees the file, no session on it, no empty
// gravity.db.damaged.
func TestEmptyLiveIsRestored(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	oneBackup(t, dir, 1, userData)
	d := newDB(t, dir)
	writeFile(t, d.Path(), "")
	writeFile(t, d.Path()+"-journal", "old journal content")
	writeFile(t, d.Path()+".damaged", "an earlier damaged database")
	d.afterLock = func() { t.Error("the lock session was opened on an empty file") }
	u := mustUpdate(t, d)
	if !u.Damaged || u.Restored == nil || u.Recreated {
		t.Errorf("Damaged=%v Restored=%v Recreated=%v", u.Damaged, u.Restored, u.Recreated)
	}
	kept, _ := filepath.Glob(d.Path() + ".orphan-*-journal")
	if len(kept) != 1 || readFile(t, kept[0]) != "old journal content" {
		t.Errorf("the journal of the empty file was not set aside: %v", kept)
	}
	if readFile(t, d.Path()+".damaged") != "an earlier damaged database" {
		t.Error("an empty file replaced the earlier damaged database")
	}
	if mustSQL(t, d.Path(), "SELECT domain FROM domainlist WHERE type = 1;") != "denied.example" {
		t.Error("the backup did not arrive")
	}
}

// Without a usable backup an empty file is treated as missing (R20), even when no list can be downloaded.
func TestEmptyLiveWithoutBackupIsRecreated(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{"lists work": listContent, "lists fail": ""} {
		t.Run(name, func(t *testing.T) {
			d := newDB(t, t.TempDir())
			writeFile(t, d.Path(), "")
			_, u, err := update(d, content)
			if err != nil || !u.Recreated || u.Damaged {
				t.Fatalf("err=%v update=%+v", err, u)
			}
			if got := mustSQL(t, d.Path(), created); got != complete {
				t.Errorf("new database:\n%s", got)
			}
		})
	}
}

// underStrace runs a whole update in a helper with one fault injected on one file.
func underStrace(t *testing.T, dir, file, syscalls, errno string) (bool, string) {
	t.Helper()
	return traced(t, helperCommand("run", dir, straceBinary, "-f", "-o", os.DevNull, "-P", file,
		"-e", "trace="+syscalls, "-e", "inject="+syscalls+":error="+errno))
}

// A failing disk looks like corruption to SQLite; if the file cannot be read, nothing is replaced. SQLite reads with
// pread64, so only our own reading is made to fail here.
func TestUnreadableSuspectAborts(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	oneBackup(t, dir, 1, userData)
	live := filepath.Join(dir, "gravity.db")
	damageHeader(t, live)
	before := readFile(t, live)
	ok, out := underStrace(t, dir, live, "read", "EIO")
	if ok || !strings.Contains(out, "cannot be read") || readFile(t, live) != before {
		t.Errorf("ok=%v, want the run to stop and keep the file: %s", ok, out)
	}
}

const newerMarker = "SELECT domain FROM domainlist WHERE domain LIKE 'from%';"

func twoBackups(t *testing.T) (dir, live string) {
	t.Helper()
	dir = userDir(t)
	oneBackup(t, dir, 1, "INSERT INTO domainlist (type, domain) VALUES (1, 'from1.example');")
	oneBackup(t, dir, 2, "INSERT INTO domainlist (type, domain) VALUES (1, 'from2.example');")
	live = filepath.Join(dir, "gravity.db")
	damageHeader(t, live)
	return dir, live
}

// TestUnreadableBackupIsSkipped (R05).
func TestUnreadableBackupIsSkipped(t *testing.T) {
	t.Parallel()
	dir, live := twoBackups(t)
	if ok, out := underStrace(t, dir, filepath.Join(dir, "gravity_backups", "gravity.db.1"), "read", "EIO"); !ok {
		t.Fatalf("one unreadable backup blocked the older one: %s", out)
	}
	if got := mustSQL(t, live, newerMarker); got != "from2.example" {
		t.Errorf("restored %q, want backup 2", got)
	}
}

// A full disk is no fault of the backup: stop, rather than fall back to older settings.
func TestFullDiskEndsTheSearch(t *testing.T) {
	t.Parallel()
	for _, errno := range []string{"ENOSPC", "EDQUOT", "EIO"} {
		t.Run(errno, func(t *testing.T) {
			dir, live := twoBackups(t)
			before := readFile(t, live)
			ok, out := underStrace(t, dir, filepath.Join(dir, "gravity.db.restore"), "write", errno)
			if ok || !strings.Contains(out, "restoring backup 1") || readFile(t, live) != before {
				t.Errorf("ok=%v, want the run to stop at backup 1: %s", ok, out)
			}
		})
	}
}

// damageIndex makes an index disagree with its table, which only the full integrity check looks at.
func damageIndex(t *testing.T, path string) {
	t.Helper()
	mustSQL(t, path, `CREATE TABLE junk (a, b); CREATE INDEX junk_i ON junk (a); INSERT INTO junk VALUES (1, 2);
.dbconfig defensive off
PRAGMA writable_schema=ON;
UPDATE sqlite_schema SET sql = 'CREATE INDEX junk_i ON junk (b)' WHERE name = 'junk_i';`)
	quick := mustSQL(t, path, "PRAGMA quick_check;")
	full, _ := trySQL(path, "PRAGMA integrity_check;")
	if quick != "ok" || full == "ok" {
		t.Fatalf("the fixture no longer separates the checks: quick %q, full %q", quick, full)
	}
}

// TestIndexDamageIsDamage (R05): quick_check would call this file sound and resync it.
func TestIndexDamageIsDamage(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	oneBackup(t, dir, 1, userData)
	live := filepath.Join(dir, "gravity.db")
	mustSQL(t, live, "PRAGMA foreign_keys=OFF; INSERT INTO adlist_by_group VALUES (1, 77);")
	damageIndex(t, live)
	u := mustUpdate(t, newDB(t, dir))
	if !u.Damaged || u.Restored == nil {
		t.Errorf("a damaged index went unnoticed: Damaged=%v Restored=%v", u.Damaged, u.Restored)
	}
}

// TestUnsoundBackupIsSkipped (R05).
func TestUnsoundBackupIsSkipped(t *testing.T) {
	t.Parallel()
	dir, live := twoBackups(t)
	damageIndex(t, filepath.Join(dir, "gravity_backups", "gravity.db.1"))
	u := mustUpdate(t, newDB(t, dir))
	if got := mustSQL(t, live, newerMarker); got != "from2.example" {
		t.Errorf("restored %q, want backup 2: was the integrity result of backup 1 ignored?", got)
	}
	if len(u.Skipped) != 1 || u.Skipped[0].Number != 1 || u.Skipped[0].Err == nil {
		t.Errorf("Skipped = %+v", u.Skipped)
	}
}

// TestBusyCopyIsRetried (R05): the copy fails at once, without waiting, while the API writes.
func TestBusyCopyIsRetried(t *testing.T) {
	t.Parallel()
	d := newDB(t, userDir(t))
	d.limits.copyPause = time.Second
	u, err := d.Recover(bg, lockDB(t, d))
	if err != nil {
		t.Fatal(err)
	}
	release := holdLock(t, d.Path(), "BEGIN IMMEDIATE;")
	go func() { time.Sleep(700 * time.Millisecond); release() }()
	if err := u.copyLive(bg); err != nil || u.Damaged {
		t.Fatalf("copy beside a short write: %v, Damaged=%v", err, u.Damaged)
	}
	if got := mustSQL(t, d.tempPath(), "SELECT count(*) FROM client;"); got != "1" {
		t.Errorf("clients copied: %s", got)
	}
	release = holdLock(t, d.Path(), "BEGIN IMMEDIATE;")
	defer release()
	if err := u.copyLive(bg); ftl.KindOf(err) != ftl.KindBusy || u.Damaged {
		t.Errorf("copy beside a long write: %v, Damaged=%v, want busy", err, u.Damaged)
	}
}

// A verdict of damage can come from a passing read error, so what a hot journal depends on stays.
func TestDamagedLiveKeepsSuperJournal(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
	dir := userDir(t)
	d := newDB(t, dir)
	shortWaits(d)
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

func shortWaits(d *DB) {
	d.limits.busy, d.limits.lockWait = ".timeout 200", 5*time.Second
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
	t.Parallel()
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
