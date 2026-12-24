package gravdb

import (
	"errors"
	"path/filepath"
	"testing"
)

// TestAllFailedNeverEmptiesBlocking (R09).
func TestAllFailedNeverEmptiesBlocking(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	live := filepath.Join(dir, "gravity.db")
	_, _, err := update(newDB(t, dir), "")
	if !errors.Is(err, ErrWouldEmptyBlocking) {
		t.Errorf("err = %v, want ErrWouldEmptyBlocking", err)
	}
	if got := mustSQL(t, live, "SELECT domain FROM gravity;"); got != "old.example" {
		t.Errorf("live domains = %q: blocking was emptied", got)
	}
}

func TestUnreadableLiveCountsAsHavingDomains(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	oneBackup(t, dir, 1, userData)
	damageHeader(t, filepath.Join(dir, "gravity.db"))
	_, _, err := update(newDB(t, dir), "")
	if !errors.Is(err, ErrWouldEmptyBlocking) {
		t.Errorf("err = %v, want ErrWouldEmptyBlocking", err)
	}
}

// TestAllowListDoesNotCountAsBlocking (R09): every block list failed; a working allow list changes nothing.
func TestAllowListDoesNotCountAsBlocking(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	_, _, err := update(newDB(t, dir), "")
	if !errors.Is(err, ErrWouldEmptyBlocking) {
		t.Errorf("err = %v, want ErrWouldEmptyBlocking", err)
	}
	if got := mustSQL(t, filepath.Join(dir, "gravity.db"), "SELECT domain FROM gravity;"); got != "old.example" {
		t.Errorf("live domains = %q: blocking was emptied", got)
	}
}

// With no block list enabled, an empty block table is what the user asked for.
func TestOnlyAllowListsEnabled(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	mustSQL(t, filepath.Join(dir, "gravity.db"), "UPDATE adlist SET enabled = 0 WHERE type = 0;")
	mustUpdate(t, newDB(t, dir))
}

// TestNothingToLoseIsNotAnError: with no domains before, an empty result is fine.
func TestNothingToLoseIsNotAnError(t *testing.T) {
	t.Parallel()
	dir := emptyDir(t)
	mustSQL(t, filepath.Join(dir, "gravity.db"), "INSERT INTO adlist (address) VALUES ('https://a.example/');")
	if _, _, err := update(newDB(t, dir), ""); err != nil {
		t.Fatal(err)
	}
}

// TestAllListsDisabledIsNotAnError (R09): the user asked for no blocking from lists.
func TestAllListsDisabledIsNotAnError(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	live := filepath.Join(dir, "gravity.db")
	mustSQL(t, live, "UPDATE adlist SET enabled = 0;")
	mustUpdate(t, newDB(t, dir))
	got := mustSQL(t, live, "SELECT count(*) FROM gravity; SELECT value FROM info WHERE property = 'gravity_count';")
	if got != "0\n0" {
		t.Errorf("got %q, want an empty list", got)
	}
}

func TestFinishedDatabase(t *testing.T) {
	t.Parallel()
	d := newDB(t, userDir(t))
	u := finished(t, d)
	got := mustSQL(t, d.tempPath(), `SELECT sql FROM sqlite_schema WHERE name IN ('idx_gravity','idx_antigravity')
		ORDER BY name; SELECT value FROM info WHERE property IN ('gravity_count','antigravity_count') ORDER BY property;
		SELECT count(*) > 0 FROM sqlite_stat1; SELECT count(*) FROM info WHERE property = 'updated';`)
	want := "CREATE INDEX idx_antigravity ON antigravity (domain, adlist_id)\n" +
		"CREATE INDEX idx_gravity ON gravity (domain, adlist_id)\n1\n2\n1\n1"
	if got != want {
		t.Errorf("finished database:\n%s\nwant:\n%s", got, want)
	}
	if totals, err := u.Totals(bg); err != nil || totals != (Totals{Blocked: 2, Allowed: 1}) {
		t.Errorf("Totals = %+v, %v", totals, err)
	}
}

// A damaged index in the new database is seen only by the full check.
func TestIndexDamageInTempNeverSwapped(t *testing.T) {
	t.Parallel()
	d := newDB(t, userDir(t))
	u := built(t, d)
	if err := ingest(u, listContent); err != nil {
		t.Fatal(err)
	}
	damageIndex(t, d.tempPath())
	if err := u.Finish(bg); err == nil {
		t.Error("Finish accepted a database with a damaged index")
	}
}

// TestCorruptTempNeverSwapped (R09).
func TestCorruptTempNeverSwapped(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	live := filepath.Join(dir, "gravity.db")
	d := newDB(t, dir)
	u := built(t, d)
	if err := ingest(u, listContent); err != nil {
		t.Fatal(err)
	}
	// A row that breaks a NOT NULL constraint behind SQLite's back: only the integrity check sees it.
	mustSQL(t, d.tempPath(), `CREATE TABLE junk (x); INSERT INTO junk VALUES (NULL);
.dbconfig defensive off
PRAGMA writable_schema=ON;
UPDATE sqlite_schema SET sql = 'CREATE TABLE junk (x NOT NULL)' WHERE name = 'junk';`)
	if err := u.Finish(bg); err == nil {
		t.Error("Finish accepted a database that fails the integrity check")
	}
	if _, err := u.Swap(bg); err == nil {
		t.Error("Swap ran after a failed Finish")
	}
	if mustSQL(t, live, "SELECT domain FROM gravity;") != "old.example" {
		t.Error("the live file changed")
	}
}
