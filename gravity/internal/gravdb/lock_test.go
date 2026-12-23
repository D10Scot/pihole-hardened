package gravdb

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
)

// processes returns the ids of live processes, other than this one, whose command line contains every part.
func processes(parts ...string) []int {
	var found []int
	entries, _ := os.ReadDir("/proc")
next:
	for _, e := range entries {
		cmdline, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err != nil || len(cmdline) == 0 {
			continue
		}
		for _, p := range parts {
			if !strings.Contains(string(cmdline), p) {
				continue next
			}
		}
		var pid int
		for _, r := range e.Name() {
			if r < '0' || r > '9' {
				continue next
			}
			pid = pid*10 + int(r-'0')
		}
		if pid != os.Getpid() {
			found = append(found, pid)
		}
	}
	return found
}

func TestLockIsExclusive(t *testing.T) {
	d := newDB(t, t.TempDir())
	first, err := d.Lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Lock(); !errors.Is(err, ErrBusy) {
		t.Errorf("second lock: %v, want ErrBusy", err)
	}
	first.Close()
	lockDB(t, d)
	info, err := os.Lstat(d.path("gravity.lock"))
	if err != nil || info.Mode().Perm()&^0o640 != 0 {
		t.Errorf("lock file %v, %v: want it kept, at most 0640", info, err)
	}
}

func TestLockRefusesLink(t *testing.T) {
	d := newDB(t, t.TempDir())
	target := d.path("elsewhere")
	if err := os.Symlink(target, d.path("gravity.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Lock(); err == nil || present(target) {
		t.Errorf("the lock followed a symbolic link: %v", err)
	}
}

// TestLockHeldByOrphanChild (R01): kill the updater while a child works; the database stays locked.
func TestLockHeldByOrphanChild(t *testing.T) {
	d := newDB(t, t.TempDir())
	parent := helperCommand("orphan", d.dir)
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	const marker = "WITH RECURSIVE c(i)"
	var children []int
	waitFor(t, "the child", func() bool {
		children = processes("sqlite3", ":memory:", marker)
		return len(children) == 1
	})
	defer func() { _ = syscall.Kill(children[0], syscall.SIGKILL) }()
	_ = parent.Process.Kill()
	_ = parent.Wait()

	if len(processes("sqlite3", ":memory:", marker)) != 1 {
		t.Fatal("the child did not outlive its parent; the test proves nothing")
	}
	if _, err := d.Lock(); !errors.Is(err, ErrBusy) {
		t.Fatalf("a second run got the lock while the orphan works: %v (is the descriptor passed to children?)", err)
	}
	_ = syscall.Kill(children[0], syscall.SIGKILL)
	waitFor(t, "the lock to be free", func() bool {
		lock, err := d.Lock()
		if err == nil {
			lock.Close()
		}
		return err == nil
	})
}
