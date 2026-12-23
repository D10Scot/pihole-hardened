package gravdb

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/ftl"
)

var (
	ftlBinary, sqlDir, straceBinary string
	bg                              = context.Background()
)

// TestMain fails, never skips, when an input is missing: a skipped test here would pass an untested updater.
func TestMain(m *testing.M) {
	actAsChildKiller()
	actAsFake()
	if actAsFTL() {
		return
	}
	ftlBinary, sqlDir = os.Getenv("PIHOLE_FTL"), os.Getenv("GRAVITY_SQL")
	var err error
	straceBinary, err = exec.LookPath("strace")
	switch {
	case ftlBinary == "":
		fail("PIHOLE_FTL is not set; it must name the built pihole-FTL")
	case sqlDir == "":
		fail("GRAVITY_SQL is not set; it must name the directory with upstream's SQL scripts")
	case err != nil:
		fail("strace is required: " + err.Error())
	}
	if mode := os.Getenv("GRAVDB_HELPER"); mode != "" {
		helper(mode, os.Getenv("GRAVDB_DIR"))
		return
	}
	raiseParallel()
	os.Exit(m.Run())
}

// Most tests wait for children and for the disk far more than they compute, so more of them run at once than there are
// processors, unless -parallel says otherwise.
func raiseParallel() {
	flag.Parse()
	set := false
	flag.Visit(func(f *flag.Flag) { set = set || f.Name == "test.parallel" })
	if !set {
		_ = flag.Set("test.parallel", itoa(max(8, runtime.GOMAXPROCS(0))))
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "FAIL:", msg)
	os.Exit(1)
}

// --- helpers ---------------------------------------------------------------

func newDB(t testing.TB, dir string) *DB {
	t.Helper()
	d, err := New(Config{Dir: dir, FTL: ftl.Runner{Binary: ftlBinary}, SQL: os.DirFS(sqlDir)})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// acquire takes the run lock, waiting out the moment in which a child being started for another test still holds a
// copy of the descriptor of a lock that was just closed.
func acquire(d *DB) (*Lock, error) {
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		lock, err := d.Lock()
		if !errors.Is(err, ErrBusy) || time.Now().After(end) {
			return lock, err
		}
	}
}

func lockDB(t testing.TB, d *DB) *Lock {
	t.Helper()
	lock, err := acquire(d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lock.Close() })
	return lock
}

// trySQL runs FTL's shell on a file, independently of the code under test.
func trySQL(path string, input string) (string, error) {
	cmd := exec.Command(ftlBinary, "sqlite3", "-ni", path)
	cmd.Stdin = strings.NewReader(".timeout 10000\n" + input + "\n")
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func mustSQL(t testing.TB, path, input string) string {
	t.Helper()
	out, err := trySQL(path, input)
	if err != nil {
		t.Fatalf("SQL on %s: %v: %s", filepath.Base(path), err, out)
	}
	return out
}

func script(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(sqlDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func readFile(t testing.TB, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeFile(t testing.TB, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	return path
}

func copyTo(t testing.TB, src, dst string) {
	t.Helper()
	writeFile(t, dst, readFile(t, src))
}

func present(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// emptyDir is a database directory holding a live database without any list.
func emptyDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	mustSQL(t, filepath.Join(dir, "gravity.db"), script(t, "gravity.db.sql"))
	return dir
}

const userData = `INSERT INTO "group" (id, name) VALUES (5, 'kids');
INSERT INTO domainlist (type, domain) VALUES (1, 'denied.example'), (0, 'allowed.example');
INSERT INTO client (ip) VALUES ('192.0.2.7');
INSERT INTO adlist (address, type) VALUES ('https://lists.example/block', 0), ('https://lists.example/allow', 1);
INSERT INTO gravity VALUES ('old.example', 1);
UPDATE info SET value = '1' WHERE property = 'gravity_count';
INSERT OR REPLACE INTO info VALUES ('gravity_count', '1');`

// userDir is a database directory with a user's settings and the domains of an earlier run.
func userDir(t testing.TB) string {
	t.Helper()
	dir := emptyDir(t)
	mustSQL(t, filepath.Join(dir, "gravity.db"), userData)
	return dir
}

const listContent = "new.example\n||abp.example^\nnot a domain!\n"

// ingest reads the lists and gives every one of them the same content.
func ingest(u *Update, content string) error {
	set, err := u.Lists(bg)
	if err != nil {
		return err
	}
	for _, l := range set.Lists {
		file := filepath.Join(u.db.dir, fmt.Sprintf("list.%d", l.ID))
		body := content
		if l.Kind == Allow {
			body = "allow.example\n"
		}
		if err := os.WriteFile(file, []byte(body), 0o640); err != nil {
			return err
		}
		if _, err := u.CheckList(bg, l, file, nil); err != nil {
			return err
		}
		if _, err := u.Parse(bg, l, file, StatusUpdated, false); err != nil {
			return err
		}
	}
	return nil
}

// built takes a directory as far as a built temporary database.
func built(t testing.TB, d *DB) *Update {
	t.Helper()
	u, err := d.Recover(bg, lockDB(t, d))
	if err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if err := u.Build(bg); err != nil {
		t.Fatalf("Build: %v", err)
	}
	return u
}

// finished takes a directory to the point just before the swap.
func finished(t testing.TB, d *DB) *Update {
	t.Helper()
	u := built(t, d)
	if err := ingest(u, listContent); err != nil {
		t.Fatalf("lists: %v", err)
	}
	if err := u.Finish(bg); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return u
}

// update is one whole run, the way the orchestration drives this package.
func update(d *DB, content string) (SwapResult, *Update, error) {
	lock, err := acquire(d)
	if err != nil {
		return SwapResult{}, nil, err
	}
	defer lock.Close()
	return updateLocked(d, lock, content)
}

// updateLocked is update for a test that already holds the lock. Parallel tests must not release and take it again:
// a child another of them is just starting holds a copy of every descriptor until it execs.
func updateLocked(d *DB, lock *Lock, content string) (SwapResult, *Update, error) {
	if _, err := d.Create(bg, lock); err != nil {
		return SwapResult{}, nil, err
	}
	u, err := d.Recover(bg, lock)
	if err != nil {
		return SwapResult{}, nil, err
	}
	defer u.Discard(bg)
	if err := u.Build(bg); err != nil {
		return SwapResult{}, u, err
	}
	if err := ingest(u, content); err != nil {
		return SwapResult{}, u, err
	}
	if err := u.Finish(bg); err != nil {
		return SwapResult{}, u, err
	}
	res, err := u.Swap(bg)
	return res, u, err
}

func mustUpdate(t testing.TB, d *DB) *Update {
	t.Helper()
	res, u, err := update(d, listContent)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	for _, w := range res.Warnings {
		t.Errorf("swap warning: %v", w)
	}
	return u
}

// userRows is everything of the user's, the part no run may lose or change.
const userRows = `SELECT 'group', id, name, enabled FROM "group" ORDER BY id;
SELECT 'domain', id, type, domain, enabled FROM domainlist ORDER BY id;
SELECT 'client', id, ip FROM client ORDER BY id;
SELECT 'list', id, type, address, enabled FROM adlist ORDER BY id;
SELECT * FROM domainlist_by_group ORDER BY 1, 2;
SELECT * FROM adlist_by_group ORDER BY 1, 2;
SELECT * FROM client_by_group ORDER BY 1, 2;`

// --- processes ---------------------------------------------------------------

// helperCommand re-runs this test binary as a separate "gravity run" that can be killed.
func helperCommand(mode, dir string, wrap ...string) *exec.Cmd {
	args := append(wrap, os.Args[0])
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(os.Environ(), "GRAVDB_HELPER="+mode, "GRAVDB_DIR="+dir)
	return cmd
}

// traced runs a command under strace. It reports whether the command ran to a successful end.
func traced(t testing.TB, cmd *exec.Cmd) (bool, string) {
	t.Helper()
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("strace: %v", err)
	}
	return err == nil, string(out)
}

func killedBy(cmd *exec.Cmd) syscall.Signal {
	if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return status.Signal()
	}
	return 0
}

func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func atoi(t testing.TB, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatalf("not a number: %q", s)
	}
	return n
}

func itoa(n int) string { return strconv.Itoa(n) }
