package gravdb

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	orphanRows = 3000
	orphanData = `PRAGMA foreign_keys=OFF;
WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<3000)
  INSERT INTO domainlist (type, domain) SELECT 1, 'd'||i||'.example' FROM c;
WITH RECURSIVE c(i) AS (SELECT 100000 UNION ALL SELECT i+1 FROM c WHERE i<102999)
  INSERT INTO domainlist_by_group SELECT i, 0 FROM c;`
	countOrphans = "SELECT count(*) FROM domainlist_by_group WHERE domainlist_id >= 100000;"
)

// copyUnderStrace runs upstream's copy script on a fresh copy of base, with strace watching the live file only.
func copyUnderStrace(t *testing.T, base string, straceArgs ...string) (*DB, bool) {
	t.Helper()
	dir := t.TempDir()
	d := newDB(t, dir)
	copyTo(t, base, d.Path())
	mustSQL(t, d.tempPath(), script(t, "gravity.db.sql"))
	copySQL, err := replacePath(script(t, "gravity_copy.sql"), d.Path())
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{"-f", "-P", d.Path(), "-e", "trace=pwrite64,pwritev2"}, straceArgs...)
	cmd := exec.Command(straceBinary, append(args, ftlBinary, "sqlite3", "-ni", d.tempPath())...)
	cmd.Stdin = strings.NewReader(copySQL)
	ok, _ := traced(t, cmd)
	return d, ok
}

// state says what is wrong with the live file, or "" if it is whole: sound, with all of the orphans or none.
func state(d *DB) string {
	integrity, _ := trySQL(d.Path(), "PRAGMA integrity_check;")
	if integrity != "ok" {
		return "integrity_check: " + strings.SplitN(integrity, "\n", 2)[0]
	}
	orphans, _ := trySQL(d.Path(), countOrphans)
	if orphans != "0" && orphans != fmt.Sprint(orphanRows) {
		return "partial commit, orphans left: " + orphans
	}
	return ""
}

// TestKillInsideCopyCommitThenRecover (R02) kills the copy at every write it makes to the live file. The control arm
// shows that the test still reaches the window in which deleting first loses data.
func TestKillInsideCopyCommitThenRecover(t *testing.T) {
	t.Parallel()
	base := filepath.Join(t.TempDir(), "live")
	mustSQL(t, base, script(t, "gravity.db.sql"))
	mustSQL(t, base, orphanData)

	trace := filepath.Join(t.TempDir(), "trace")
	if _, ok := copyUnderStrace(t, base, "-o", trace); !ok {
		t.Fatal("the undisturbed copy failed")
	}
	writes := strings.Count(readFile(t, trace), "pwrite")
	if writes < 3 {
		t.Fatalf("the copy wrote the live file %d times, want at least 3; the test no longer reaches the commit", writes)
	}

	controlFailures := 0
	for n := 1; n <= writes; n++ {
		kill := fmt.Sprintf("inject=pwrite64,pwritev2:signal=KILL:when=%d", n)
		var line [2]string
		var hot bool
		for arm := range line {
			d, ok := copyUnderStrace(t, base, "-e", kill, "-o", os.DevNull)
			if ok {
				t.Fatalf("write %d: the copy was not killed", n)
			}
			hot = present(d.Path() + "-journal")
			control := arm == 1
			if control {
				temps, _ := filepath.Glob(d.tempPath() + "*")
				for _, f := range temps {
					os.Remove(f)
				}
			}
			// The start of a new run: the production code, in both arms.
			if _, err := d.Recover(bg, lockDB(t, d)); err != nil {
				line[arm] = "Recover: " + err.Error()
				if !control {
					t.Errorf("write %d: %s", n, line[arm])
				}
			} else {
				line[arm] = state(d)
			}
			if temps, _ := filepath.Glob(d.tempPath() + "*"); len(temps) != 0 {
				t.Errorf("write %d: Recover left %v", n, temps)
			}
		}
		if line[0] != "" {
			t.Errorf("write %d: recovering before deleting left a broken live file: %s", n, line[0])
		}
		if line[1] != "" {
			controlFailures++
		}
		t.Logf("kill at write %2d  hot journal %-5v  recover first: %-4s control: %s",
			n, hot, orOK(line[0]), orOK(line[1]))
	}
	if controlFailures == 0 {
		t.Error("the control (temporary files deleted first) never damaged the live file: the dangerous window is not reached")
	}
	t.Logf("%d writes, control damaged the live file at %d of them", writes, controlFailures)
}

func orOK(s string) string {
	if s == "" {
		return "ok"
	}
	return s
}
