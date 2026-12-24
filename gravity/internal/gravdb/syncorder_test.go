package gravdb

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	tracedExec   = regexp.MustCompile(`^(\d+) +execve\("([^"]*)"`)
	tracedSync   = regexp.MustCompile(`^(\d+) +(?:fsync|fdatasync)\(\d+<([^>]*)>`)
	tracedRename = regexp.MustCompile(`^(\d+) +rename\w*\(.*?"([^"]*)".*?"([^"]*)"`)
)

// flushes runs a helper and lists the updater's own flushes and renames, leaving out those of its children.
func flushes(t *testing.T, mode, dir string) []string {
	t.Helper()
	trace := filepath.Join(t.TempDir(), "trace")
	ok, out := traced(t, helperCommand(mode, dir, straceBinary, "-f", "-y", "-s", "512", "-o", trace,
		"-e", "trace=execve,fsync,fdatasync,?rename,?renameat,?renameat2"))
	if !ok {
		t.Fatalf("%s: %s", mode, out)
	}
	name := func(path string) string {
		if path == dir {
			return "."
		}
		return strings.TrimPrefix(path, dir+"/")
	}
	children := map[string]bool{}
	var events []string
	for _, line := range strings.Split(readFile(t, trace), "\n") {
		if m := tracedExec.FindStringSubmatch(line); m != nil && m[2] == ftlBinary {
			children[m[1]] = true
		}
		if m := tracedSync.FindStringSubmatch(line); m != nil && !children[m[1]] {
			events = append(events, "sync "+name(m[2]))
		}
		// A rename that failed, of a backup that does not exist yet, changes nothing.
		if m := tracedRename.FindStringSubmatch(line); m != nil && !children[m[1]] && !strings.Contains(line, "= -1 ") {
			events = append(events, "rename "+name(m[2])+" "+name(m[3]))
		}
	}
	return events
}

func wantFlushes(t *testing.T, got []string, want string) {
	t.Helper()
	if !slices.Equal(got, strings.Split(want, "\n")) {
		t.Errorf("flushes and renames:\n%s\nwant:\n%s", strings.Join(got, "\n"), want)
	}
}

// TestSyncOrder (R05, R10, R20): everything is on disk before it gets its name, and each rename is flushed. A power
// cut cannot be staged in a test, so the order of the calls is pinned instead.
func TestSyncOrder(t *testing.T) {
	t.Parallel()
	t.Run("create", func(t *testing.T) {
		wantFlushes(t, flushes(t, "create", t.TempDir()), `sync gravity.db_temp
rename gravity.db_temp gravity.db
sync .`)
	})
	t.Run("update", func(t *testing.T) {
		wantFlushes(t, flushes(t, "run", userDir(t)), `sync .
sync gravity_backups/gravity.db.new
sync gravity_backups
sync gravity.db_temp
sync gravity.db_temp
rename gravity.db_temp gravity.db
sync .
rename gravity_backups/gravity.db.new gravity_backups/gravity.db.1
sync gravity_backups`)
	})
	t.Run("restore", func(t *testing.T) {
		dir := userDir(t)
		oneBackup(t, dir, 1, userData)
		damageHeader(t, filepath.Join(dir, "gravity.db"))
		wantFlushes(t, flushes(t, "run", dir), `sync gravity.db.restore
sync .
sync gravity_backups/gravity.db.new
sync gravity_backups
sync gravity.db_temp
sync gravity.db_temp
rename gravity.db.damaged.new gravity.db.damaged
sync .
sync .
rename gravity.db_temp gravity.db
sync .
rename gravity_backups/gravity.db.1 gravity_backups/gravity.db.2
rename gravity_backups/gravity.db.new gravity_backups/gravity.db.1
sync gravity_backups`)
	})
	t.Run("restore past a backup", func(t *testing.T) {
		dir := userDir(t)
		mustSQL(t, oneBackup(t, dir, 1, userData), "DELETE FROM info WHERE property = 'version';")
		oneBackup(t, dir, 2, userData)
		damageHeader(t, filepath.Join(dir, "gravity.db"))
		wantFlushes(t, flushes(t, "run", dir), `sync gravity.db.restore
sync gravity.db.restore
sync .
sync gravity_backups/gravity.db.new
sync gravity_backups
sync gravity.db_temp
sync gravity.db_temp
rename gravity.db.damaged.new gravity.db.damaged
sync .
sync .
rename gravity_backups/gravity.db.1 gravity_backups/gravity.db.skipped.1
sync gravity_backups
rename gravity.db_temp gravity.db
sync .
rename gravity_backups/gravity.db.2 gravity_backups/gravity.db.3
rename gravity_backups/gravity.db.new gravity_backups/gravity.db.1
sync gravity_backups`)
	})
}
