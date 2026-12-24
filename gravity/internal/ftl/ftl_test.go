package ftl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var binary string

// TestMain fails, never skips, when an input is missing.
func TestMain(m *testing.M) {
	binary = os.Getenv("PIHOLE_FTL")
	if _, err := exec.LookPath("strace"); binary == "" || err != nil {
		fmt.Fprintln(os.Stderr, "FAIL: these tests need PIHOLE_FTL (the built pihole-FTL) and strace")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// A cancelled child takes what it started with it: the whole process group is killed.
func TestCancelKillsTheGroup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	res, err := Runner{Binary: "/bin/sh"}.Run(ctx, Command{Args: []string{"-c", "sleep 30 & echo $!; wait"}})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	pid := strings.TrimSpace(res.Stdout)
	if _, err := strconv.Atoi(pid); err != nil {
		t.Fatalf("no process id: %q", res.Stdout)
	}
	running := func() bool {
		stat, err := os.ReadFile("/proc/" + pid + "/stat")
		// A zombie has ended; only its parent's wait is missing.
		return err == nil && !strings.Contains(string(stat), ") Z ")
	}
	for end := time.Now().Add(5 * time.Second); running(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the grandchild outlived the cancelled child")
		}
	}
}

const endless = "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c) SELECT count(*) FROM c;"

func TestSanitize(t *testing.T) {
	for in, want := range map[string]string{
		"  [\u2713] ok\n":                   "  [\u2713] ok",
		"\r  [i] 5%\r  [\u2713] Parsed\r\n": "  [\u2713] Parsed",
		"a\x1b[31mred\x1b[0m\x00b\x07":      "aredb",
		"Done.":                             "",
		"DoDone.ne. x":                      " x",
		"Do\x00ne. D\x1b[1mone.":            "",
		"https://x/Done./y":                 "https://x//y",
		strings.Repeat("\u00e9", 300):       strings.Repeat("\u00e9", 200),
		"bad \xff byte":                     "bad  byte",
	} {
		if got := Sanitize(in); got != want {
			t.Errorf("Sanitize(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Sanitize(strings.Repeat("x\n", OutputLimit)); len(got) > OutputLimit {
		t.Errorf("%d bytes came out", len(got))
	}
}

func TestClassify(t *testing.T) {
	for stderr, want := range map[string]ErrorKind{
		"Parse error in 5th command line argument: database is locked (5)\n":                                      KindBusy,
		"Error near line 3: database is locked\n":                                                                 KindBusy,
		"Error in 5th command line argument: database or disk is full\n":                                          KindFull,
		"Error: unable to open database \"g.db\": disk I/O error\n":                                               KindIO,
		"Parse error near line 2: database disk image is malformed (11)\n":                                        KindCorrupt,
		"Error: stepping, database disk image is malformed (11)\n":                                                KindCorrupt,
		"Parse error: malformed database schema (x) - near \"y\": syntax error (11)\n":                            KindCorrupt,
		"Error near line 2: file is not a database\n":                                                             KindNotADB,
		"Error near line 3: file is not a database\nParse error near line 9: no such table: OLD.x\n":              KindNotADB,
		"Parse error near line 1: database disk image is malformed (11)\nError near line 2: database is locked\n": KindBusy,
		// Text chosen by the database must not decide.
		"Error near line 1: UNIQUE constraint failed: database disk image is malformed\n":               KindUnknown,
		"Error near line 1: no such table: file is not a database\n":                                    KindUnknown,
		"  database disk image is malformed\n":                                                          KindUnknown,
		"Error near line 1: FOREIGN KEY constraint failed\nError near line 2: file is not a database\n": KindUnknown,
		"something else\n": KindUnknown,
		"":                 KindUnknown,
	} {
		if got := Classify(stderr); got != want {
			t.Errorf("Classify(%q) = %d, want %d", stderr, got, want)
		}
	}
}

// TestKindsFromFTL checks the wording against the real shell, so a changed message shows up here.
func TestKindsFromFTL(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "t.db")
	r := Runner{Binary: binary}
	sql := func(r Runner, args ...string) error {
		_, err := r.Run(context.Background(), Command{Args: append([]string{"sqlite3", "-ni"}, args...)})
		return err
	}
	if err := sql(r, db, "create table t(x);", "insert into t values (1);"); err != nil {
		t.Fatal(err)
	}
	junk := filepath.Join(dir, "junk.db")
	os.WriteFile(junk, []byte(strings.Repeat("junk", 500)), 0o600)
	if err := sql(r, junk, "select * from sqlite_schema;"); KindOf(err) != KindNotADB {
		t.Errorf("not a database: %v", err)
	}
	s, err := r.StartSession(db)
	if err != nil {
		t.Fatal(err)
	}
	s.Send("BEGIN EXCLUSIVE;\n.print held\n")
	if err := s.Expect(context.Background(), "held"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{".timeout 100", "select * from t;"}, {".timeout 100", "insert into t values (2);"}} {
		if err := sql(r, append([]string{db}, args...)...); KindOf(err) != KindBusy {
			t.Errorf("locked (%s): %v", args[1], err)
		}
	}
	s.Close()
	for errno, want := range map[string]ErrorKind{"ENOSPC": KindFull, "EIO": KindIO} {
		cmd := exec.Command("strace", "-f", "-o", os.DevNull, "-P", db+"-journal", "-P", db, "-e",
			"trace=pwrite64,pwritev2", "-e", "inject=pwrite64,pwritev2:error="+errno,
			binary, "sqlite3", "-ni", db, "insert into t values (3);")
		var stderr strings.Builder
		cmd.Stderr = &stderr
		if err := cmd.Run(); err == nil || Classify(stderr.String()) != want {
			t.Errorf("%s: %v %q", errno, err, stderr.String())
		}
	}
}

func TestExitAndSignal(t *testing.T) {
	r := Runner{Binary: binary}
	_, err := r.Run(context.Background(), Command{Args: []string{"sqlite3", "-ni", ":memory:", "nonsense;"}})
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 1 || exit.Kind != KindUnknown {
		t.Errorf("a failing statement: %#v", err)
	}
}

func child(t *testing.T, marker string) int {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		entries, _ := os.ReadDir("/proc")
		for _, e := range entries {
			cmdline, _ := os.ReadFile("/proc/" + e.Name() + "/cmdline")
			if pid, err := strconv.Atoi(e.Name()); err == nil && strings.Contains(string(cmdline), marker) {
				return pid
			}
		}
	}
	return 0
}

// TestChildSetup reads a running child's environment, descriptors and group from the kernel, then cancels it.
func TestChildSetup(t *testing.T) {
	lock, err := os.Create(filepath.Join(t.TempDir(), "lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	environ := []string{"HOME=/h", "LANG=C", "LC_ALL=C", "TZ=UTC", "PATH=/bin", "SECRET=1", "SQLITE_TMPDIR=/elsewhere",
		"https_proxy=http://p", "LD_PRELOAD=/x.so", "FTLCONF_webserver_api_password=hunter2"}
	r := Runner{Binary: binary, TmpDir: "/scratch", Lock: lock, Environ: environ}
	marker := endless + " -- " + t.Name()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() {
		_, err := r.Run(ctx, Command{Args: []string{"sqlite3", "-ni", ":memory:", marker}})
		done <- err
	}()
	pid := child(t, marker)
	if pid == 0 {
		t.Fatal("the child never appeared")
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.FieldsFunc(string(raw), func(r rune) bool { return r == 0 })
	slices.Sort(got)
	want := []string{"HOME=/h", "LANG=C", "LC_ALL=C", "SQLITE_TMPDIR=/scratch", "TZ=UTC"}
	if !slices.Equal(got, want) {
		t.Errorf("child environment %v, want %v", got, want)
	}
	if target, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/3", pid)); target != lock.Name() {
		t.Errorf("descriptor 3 is %q, %v: the lock is not inherited", target, err)
	}
	stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	if fields[2] != strconv.Itoa(pid) {
		t.Errorf("process group %s, want its own (%d)", fields[2], pid)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("cancelling did not end the child")
	}
	if withConfig := r.env(true); !slices.Contains(withConfig, "FTLCONF_webserver_api_password=hunter2") {
		t.Error("a configuration read must see FTLCONF_*")
	}
}

func TestOutputIsBoundedAndDrained(t *testing.T) {
	const flood = "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<300000) " +
		"SELECT printf('%s %d', hex(zeroblob(30)), i) FROM c;"
	r := Runner{Binary: binary}
	for _, tail := range []bool{false, true} {
		res, err := r.Run(context.Background(), Command{
			Args: []string{"sqlite3", "-ni", ":memory:", flood}, MaxStdout: 1000, Tail: tail})
		if err != nil || !res.Truncated || len(res.Stdout) != 1000 {
			t.Fatalf("tail=%v: %d bytes, truncated %v, %v", tail, len(res.Stdout), res.Truncated, err)
		}
		if tail != strings.HasSuffix(res.Stdout, " 300000\n") {
			t.Errorf("tail=%v kept the wrong end", tail)
		}
	}
}

func TestSession(t *testing.T) {
	r := Runner{Binary: binary}
	s, err := r.StartSession(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	s.Send(".bail on\n.print one\n")
	if err := s.Expect(context.Background(), "one"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := s.Expect(ctx, "never"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waiting is not bounded: %v", err)
	}
	s.Send("nonsense;\n.print two\n")
	var exit *ExitError
	if err := s.Expect(context.Background(), "two"); !errors.As(err, &exit) {
		t.Errorf("early death: %v", err)
	}
	s.Close()
}
