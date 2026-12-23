package gravdb

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

// strace counts injection points per process, so killing a whole run at call number n only ever reaches the first
// few children. Here every child is targeted in turn: the test binary stands in for pihole-FTL and traces the one
// named in the plan.

const (
	wrapName  = "ftlwrap"
	killCalls = "read pread64 pwrite64,pwritev2 fsync,fdatasync ?unlink,unlinkat ?ftruncate"
)

var allKills = os.Getenv("GRAVITY_LARGE") != ""

type killPlan struct {
	Real, Strace string
	Child, N     int // Child 0: trace every child to count its calls
	Set          string
	Parent       bool // also kill the updater
}

// childLog is what the counting run records about one child.
type childLog struct {
	args, input string
	calls       map[string]int // by entry of killCalls
}

func actAsChildKiller() {
	if filepath.Base(os.Args[0]) != wrapName {
		return
	}
	dir := filepath.Dir(os.Args[0])
	var plan killPlan
	b, err := os.ReadFile(filepath.Join(dir, "plan"))
	if err == nil {
		err = json.Unmarshal(b, &plan)
	}
	if err != nil {
		fail(err.Error())
	}
	// Children start one after another, so the lines of this file number them.
	seen, _ := os.ReadFile(filepath.Join(dir, "children"))
	index := bytes.Count(seen, []byte("\n")) + 1
	appendTo(filepath.Join(dir, "children"), strings.ReplaceAll(strings.Join(os.Args[1:], " "), "\n", " ")+"\n")

	args := append([]string{plan.Real}, os.Args[1:]...)
	if plan.Child != 0 && plan.Child != index {
		fail(syscall.Exec(plan.Real, args, os.Environ()).Error())
	}
	trace := []string{"-f", "-o", os.DevNull}
	var tee *os.File // what the child reads is recorded here, when counting
	if plan.Child == 0 {
		calls := strings.NewReplacer(" ", ",").Replace(killCalls)
		trace = []string{"-f", "-o", filepath.Join(dir, "calls."+itoa(index)), "-e", "trace=" + calls}
		input, err := os.OpenFile(filepath.Join(dir, "input."+itoa(index)), os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			fail(err.Error())
		}
		tee = input
	} else {
		trace = append(trace, "-e", "trace="+plan.Set, "-e", "inject="+plan.Set+":signal=KILL:when="+itoa(plan.N))
	}
	cmd := exec.Command(plan.Strace, append(trace, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if tee != nil {
		// A pipe that Wait does not wait for: a child that fails leaves while the updater still holds its input open.
		cmd.Stdin = nil
		pipe, err := cmd.StdinPipe()
		if err != nil {
			fail(err.Error())
		}
		go func() {
			_, _ = io.Copy(pipe, io.TeeReader(os.Stdin, tee))
			_ = pipe.Close()
		}()
	}
	// Descriptor 3 is the run lock; the real child would have inherited it.
	var st syscall.Stat_t
	if syscall.Fstat(3, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG {
		cmd.ExtraFiles = []*os.File{os.NewFile(3, "lock")}
	}
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		os.Exit(0)
	case errors.As(err, &exit) && killedBy(cmd) == syscall.SIGKILL:
		appendTo(filepath.Join(dir, "fired"), "x")
		if plan.Parent {
			// Before this process ends, so that the updater never learns how its child did.
			_ = syscall.Kill(os.Getppid(), syscall.SIGKILL)
		}
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		select {}
	case errors.As(err, &exit):
		os.Exit(exit.ExitCode())
	}
	fail(err.Error())
}

func appendTo(path, s string) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fail(err.Error())
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		fail(err.Error())
	}
}

// wrappedRun runs a whole update in a helper whose children follow the plan.
func wrappedRun(t *testing.T, dir string, plan killPlan) (ctl string, ok bool, out string) {
	t.Helper()
	ctl = t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(self, filepath.Join(ctl, wrapName)); err != nil {
		t.Fatal(err)
	}
	plan.Real, plan.Strace = ftlBinary, straceBinary
	b, _ := json.Marshal(plan)
	writeFile(t, filepath.Join(ctl, "plan"), string(b))
	cmd := helperCommand("run", dir)
	cmd.Env = append(cmd.Env, "PIHOLE_FTL="+filepath.Join(ctl, wrapName))
	ok, out = traced(t, cmd)
	return ctl, ok, out
}

var traceLine = regexp.MustCompile(`(?m)^\d+ +(\w+)\(`)

func countChildren(t *testing.T, dir string) []childLog {
	t.Helper()
	ctl, ok, out := wrappedRun(t, dir, killPlan{})
	if !ok {
		t.Fatalf("the counting run failed: %s", out)
	}
	var children []childLog
	for i, args := range strings.Split(strings.TrimSpace(readFile(t, filepath.Join(ctl, "children"))), "\n") {
		c := childLog{args: args, input: readFile(t, filepath.Join(ctl, "input."+itoa(i+1))), calls: map[string]int{}}
		for _, m := range traceLine.FindAllStringSubmatch(readFile(t, filepath.Join(ctl, "calls."+itoa(i+1))), -1) {
			for _, set := range strings.Fields(killCalls) {
				for _, name := range strings.Split(set, ",") {
					if strings.TrimPrefix(name, "?") == m[1] {
						c.calls[set]++
					}
				}
			}
		}
		children = append(children, c)
	}
	return children
}

type kill struct {
	child, n int
	set      string
	parent   bool
}

// killsFor picks the kills for the children. The normal suite takes one kill in the middle of each kind of writing
// call of each child, alternating between "child only" and "child and updater", and one at its last write; GRAVITY_LARGE takes every such call
// and every pread64, both ways. A child that writes nothing is killed while it reads.
func killsFor(children []childLog) []kill {
	var kills []kill
	for i, c := range children {
		writes := false
		for set := range c.calls {
			writes = writes || (set != "read" && set != "pread64")
		}
		for j, set := range strings.Fields(killCalls) {
			count := c.calls[set]
			switch {
			case count == 0 || (set == "read" && (writes || c.calls["pread64"] > 0)):
			case allKills:
				for n := 1; n <= count; n++ {
					kills = append(kills, kill{i + 1, n, set, false}, kill{i + 1, n, set, true})
				}
			case set != "pread64" || !writes:
				kills = append(kills, kill{i + 1, (count + 1) / 2, set, (i+j)%2 == 0})
				// At its last write a database is half changed, and only its journal can put it right.
				if set == "pwrite64,pwritev2" && count > 1 {
					kills = append(kills, kill{i + 1, count, set, true})
				}
			}
		}
	}
	return kills
}

type killScenario struct {
	base   string
	has    []func(childLog) bool // children that must be among those targeted
	before func(t *testing.T, dir string) any
	check  func(t *testing.T, dir string, state any, succeeded bool)
}

// TestKillEachChild (R02, R10): kill every child of an update, on the ordinary path, with a migration and on the
// restore path, with and without the updater. Nothing is lost and the next run succeeds.
func TestKillEachChild(t *testing.T) {
	t.Parallel()
	for name, scenario := range map[string]func(*testing.T) killScenario{
		"live": liveScenario, "migration": migrationScenario, "restore": restoreScenario,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := scenario(t)
			children := countChildren(t, cloneDir(t, s.base))
			for i, must := range s.has {
				if !slicesAny(children, must) {
					t.Fatalf("required child %d is not among the %d children", i, len(children))
				}
			}
			kills := killsFor(children)
			covered := map[int]int{}
			for _, k := range kills {
				dir := cloneDir(t, s.base)
				state := s.before(t, dir)
				ctl, ok, out := wrappedRun(t, dir, killPlan{Child: k.child, N: k.n, Set: k.set, Parent: k.parent})
				if !present(filepath.Join(ctl, "fired")) {
					t.Fatalf("child %d was not killed at %s number %d: %s", k.child, k.set, k.n, out)
				}
				waitForLock(t, newDB(t, dir))
				s.check(t, dir, state, ok)
				if t.Failed() {
					t.Fatalf("child %d (%s) at %s number %d, updater killed %v: %s", k.child,
						children[k.child-1].args, k.set, k.n, k.parent, out)
				}
				covered[k.child]++
				_ = os.RemoveAll(dir)
				_ = os.RemoveAll(ctl)
			}
			for i, c := range children {
				t.Logf("child %2d: %4d kills, calls %v, %.60s", i+1, covered[i+1], c.calls, c.args)
				if covered[i+1] == 0 {
					t.Errorf("child %d was never killed", i+1)
				}
			}
			t.Logf("%s: %d children, %d kills", name, len(children), len(kills))
		})
	}
}

func slicesAny(children []childLog, match func(childLog) bool) bool {
	for _, c := range children {
		if match(c) {
			return true
		}
	}
	return false
}

// waitForLock waits for the children of a killed updater, which hold the run lock until they end.
func waitForLock(t *testing.T, d *DB) {
	t.Helper()
	waitFor(t, "the orphaned children", func() bool {
		lock, err := d.Lock()
		if err == nil {
			lock.Close()
		}
		return err == nil
	})
}

func feeds(text string) func(childLog) bool {
	return func(c childLog) bool { return strings.Contains(c.input, text) }
}

func runs(text string) func(childLog) bool {
	return func(c childLog) bool { return strings.Contains(c.args, text) }
}

// Text that only one of upstream's two scripts has.
const resyncMark = "CREATE TEMP TABLE adlist_run"

func copies(c childLog) bool {
	return strings.Contains(c.input, `INSERT OR REPLACE INTO "group"`) && !strings.Contains(c.input, resyncMark)
}

const addOrphan = "PRAGMA foreign_keys=OFF; INSERT INTO client_by_group VALUES (999, 0);"

// liveChecks: the live name holds a database, sound, with the user's rows from before or after the repairs, and the
// old or the new domains.
func liveChecks(base string, t *testing.T) (func(*testing.T, string) any, func(*testing.T, string, any, bool)) {
	t.Helper()
	clean := cloneDir(t, base)
	mustUpdate(t, newDB(t, clean))
	want := mustSQL(t, filepath.Join(clean, "gravity.db"), userRows)
	before := func(t *testing.T, dir string) any {
		info, err := os.Stat(filepath.Join(dir, "gravity.db"))
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	check := func(t *testing.T, dir string, state any, succeeded bool) {
		d := newDB(t, dir)
		now, err := os.Lstat(d.Path())
		if err != nil {
			t.Fatalf("no gravity.db: %v", err)
		}
		if !os.SameFile(state.(os.FileInfo), now) {
			for _, suffix := range journalSuffixes[:2] {
				if present(d.Path() + suffix) {
					t.Errorf("the new database sits beside an old %s", suffix)
				}
			}
		} else if succeeded {
			t.Error("the run reported success without replacing the database")
		}
		lock := lockDB(t, d)
		if _, err := d.Recover(bg, lock); err != nil {
			t.Fatalf("the next run cannot start: %v", err)
		}
		if got := mustSQL(t, d.Path(), "PRAGMA integrity_check;"); got != "ok" {
			t.Errorf("after recovery: %s", got)
		}
		// Never empty: that would be blocking switched off.
		if got := mustSQL(t, d.Path(), liveDomains); got != "old.example" && !strings.HasPrefix(got, "new.example") {
			t.Errorf("neither the old nor the new domains: %q", got)
		}
		if _, _, err := updateLocked(d, lock, listContent); err != nil {
			t.Fatalf("the next run: %v", err)
		}
		if got := mustSQL(t, d.Path(), userRows); got != want {
			t.Errorf("after the next run:\n%s\nwant:\n%s", got, want)
		}
		lock.Close()
	}
	return before, check
}

func liveScenario(t *testing.T) killScenario {
	base := userDir(t)
	mustSQL(t, filepath.Join(base, "gravity.db"), addOrphan)
	before, check := liveChecks(base, t)
	return killScenario{base: base, before: before, check: check,
		has: []func(childLog) bool{feeds(resyncMark), copies, feeds("DELETE FROM client_by_group"),
			runs("parseList"), runs("checkList")}}
}

func migrationScenario(t *testing.T) killScenario {
	base := t.TempDir()
	live := filepath.Join(base, "gravity.db")
	atVersion(t, live, 17)
	mustSQL(t, live, "INSERT INTO gravity VALUES ('old.example', 1);")
	mustSQL(t, live, addOrphan)
	before, check := liveChecks(base, t)
	return killScenario{base: base, before: before, check: check,
		has: []func(childLog) bool{feeds(script(t, "migrations/17_to_18.sql")), feeds(resyncMark)}}
}

func restoreScenario(t *testing.T) killScenario {
	base := userDir(t)
	backup := filepath.Join(base, "gravity_backups", "gravity.db.1")
	if err := os.Mkdir(filepath.Dir(backup), 0o750); err != nil {
		t.Fatal(err)
	}
	atVersion(t, backup, 19)
	live := filepath.Join(base, "gravity.db")
	clean := cloneDir(t, base)
	damageHeader(t, live)
	damaged := readFile(t, live)
	damageHeader(t, filepath.Join(clean, "gravity.db"))
	mustUpdate(t, newDB(t, clean))
	want := mustSQL(t, filepath.Join(clean, "gravity.db"), userRows)
	return killScenario{base: base,
		has:    []func(childLog) bool{feeds(script(t, "migrations/19_to_20.sql")), copies},
		before: func(*testing.T, string) any { return nil },
		check: func(t *testing.T, dir string, _ any, _ bool) {
			d := newDB(t, dir)
			if !present(d.Path()) {
				t.Fatal("no gravity.db")
			}
			if readFile(t, d.Path()) != damaged && readFile(t, d.Path()+".damaged") != damaged {
				t.Error("the damaged file was replaced without being kept")
			}
			mustUpdate(t, d)
			if got := mustSQL(t, d.Path(), userRows); got != want {
				t.Errorf("after the next run:\n%s\nwant:\n%s", got, want)
			}
			if readFile(t, d.Path()+".damaged") != damaged {
				t.Error("gravity.db.damaged lost the damaged content")
			}
		}}
}
