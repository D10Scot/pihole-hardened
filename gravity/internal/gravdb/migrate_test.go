package gravdb

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

const v1Data = `INSERT INTO whitelist (domain) VALUES ('allowed.example');
INSERT INTO blacklist (domain) VALUES ('denied.example');
INSERT INTO regex (domain) VALUES ('^ads\.');
INSERT INTO adlist (address) VALUES ('https://lists.example/block');`

// atVersion is a database with the v1 data, upgraded to v by upstream's scripts. From version 5 it has a client, added
// before later scripts add the date columns.
func atVersion(t *testing.T, path string, v int) {
	t.Helper()
	mustSQL(t, path, readFile(t, "testdata/v1.sql"))
	mustSQL(t, path, v1Data)
	for i := 1; i < v; i++ {
		mustSQL(t, path, ".bail on\n"+script(t, fmt.Sprintf("migrations/%d_to_%d.sql", i, i+1)))
		if i+1 == 5 {
			mustSQL(t, path, "INSERT INTO client (ip) VALUES ('192.0.2.1');")
		}
	}
}

const version = "SELECT value FROM info WHERE property = 'version';"

// TestMigrateEveryVersion (R03) takes each old layout through a whole run.
func TestMigrateEveryVersion(t *testing.T) {
	t.Parallel()
	for v := 1; v <= SchemaVersion; v++ {
		t.Run(fmt.Sprint(v), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			live := filepath.Join(dir, "gravity.db")
			atVersion(t, live, v)
			u := mustUpdate(t, newDB(t, dir))
			if u.Damaged || u.Restored != nil {
				t.Fatalf("an old database was taken for damaged: %+v", u)
			}
			got := mustSQL(t, live, version+` SELECT type, domain FROM domainlist ORDER BY type;
				SELECT address FROM adlist; PRAGMA integrity_check;`)
			want := "21\n0|allowed.example\n1|denied.example\n3|^ads\\.\nhttps://lists.example/block\nok"
			if got != want {
				t.Errorf("after the run:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

// TestFailedMigrationKeepsVersion (R03): a database that upstream's script cannot upgrade stays where it was.
func TestFailedMigrationKeepsVersion(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	live := filepath.Join(dir, "gravity.db")
	atVersion(t, live, 19)
	mustSQL(t, live, "DROP VIEW vw_regex_whitelist;")
	d := newDB(t, dir)
	u, err := d.Recover(bg, lockDB(t, d))
	if err != nil {
		t.Fatal(err)
	}
	err = u.Build(bg)
	got := mustSQL(t, live, version+" SELECT count(*) FROM sqlite_schema WHERE name = 'vw_allowlist';")
	if got != "19\n0" {
		t.Errorf("half migrated: version and count of the new view are %q, want 19 and 0 (is .bail on missing?)", got)
	}
	if err == nil {
		t.Error("Build succeeded although the migration could not")
	}
	if u.Damaged {
		t.Error("a failing migration was taken for damage")
	}
}

// TestNewerSchemaRefused (R03).
func TestNewerSchemaRefused(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	live := filepath.Join(dir, "gravity.db")
	mustSQL(t, live, `PRAGMA foreign_keys=OFF; UPDATE info SET value = 22 WHERE property = 'version';
		INSERT INTO domainlist_by_group VALUES (999, 0);`)
	before := readFile(t, live)
	d := newDB(t, dir)
	_, u, err := update(d, listContent)
	if !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("err = %v, want ErrNewerSchema", err)
	}
	if u.Damaged || readFile(t, live) != before {
		t.Error("a newer database was touched")
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "gravity_backups")); len(entries) != 0 {
		t.Errorf("backups were written: %v", entries)
	}
}
