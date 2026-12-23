package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// started is what the stub in FTL's place saw.
type started struct {
	lines []string
	env   []string
}

func (s started) value(name string) string {
	for _, l := range s.lines {
		if v, ok := strings.CutPrefix(l, name); ok {
			return v
		}
	}
	return ""
}

func (s started) children() string {
	var out []string
	for _, l := range s.lines {
		if v, ok := strings.CutPrefix(l, "child="); ok {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return strings.Join(out, ", ")
}

func stubReport(t *testing.T, report string) started {
	t.Helper()
	until(t, "FTL to be started", 30*time.Second, func() bool { _, err := os.Stat(report); return err == nil })
	read := func(path string) []string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	return started{lines: read(report), env: read(report + ".env")}
}

// The start-up must end as FTL, whatever happens before.
func TestStartAlwaysExecsFTL(t *testing.T) {
	newer := func(f *fixture) {
		f.create()
		f.sql("UPDATE info SET value = '99' WHERE property = 'version';")
	}
	cases := map[string]struct {
		arrange func(*fixture)
		config  testConfig
		printed string
	}{
		"all well":                        {arrange: func(f *fixture) { f.create() }},
		"prepare fails on a newer schema": {arrange: newer, printed: "newer than this version"},
		"prepare panics":                  {config: testConfig{PanicInPrepare: true}, printed: "scripts broke on purpose"},
		"start panics":                    {config: testConfig{PanicInStart: true}, printed: "clock broke on purpose"},
		"prepare cannot be started":       {config: testConfig{Self: "/nonexistent/pihole"}, printed: "Could not prepare"},
		"the database is damaged": {
			arrange: func(f *fixture) {
				if err := os.WriteFile(f.db(), []byte("not a database at all, not even close to one"), 0o640); err != nil {
					f.t.Fatal(err)
				}
			},
		},
		"the lock is taken": {
			arrange: func(f *fixture) { f.create(); unsettle(f); hold(f) },
			config:  testConfig{LockWait: 200 * time.Millisecond},
			printed: "already running",
		},
		"the database directory is missing": {
			arrange: func(f *fixture) { f.a.dir = filepath.Join(f.a.dir, "missing", "deeper") },
			printed: "Preparing the gravity database",
		},
		"the settings cannot be recorded": {
			arrange: func(f *fixture) {
				f.create()
				if err := os.MkdirAll(filepath.Join(f.a.recordedPath(), "in-the-way"), 0o750); err != nil {
					f.t.Fatal(err)
				}
			},
			printed: "Could not record files.gravity",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			stub, report := stubFTL(t)
			f.a.ftl = stub
			// A first run that fails must not reach the internet from a test: there is no network.
			if c.arrange != nil {
				c.arrange(f)
			}
			p := f.command(c.config, "start").start(t)
			t.Cleanup(func() { killAll(filepath.Dir(stub)) })
			if code := p.wait(t, 90*time.Second); code != 0 {
				t.Fatalf("exit %d:\n%s", code, p.text())
			}
			s := stubReport(t, report)
			f.expectStarted(s)
			if !strings.Contains(p.text(), c.printed) {
				t.Errorf("output lacks %q:\n%s", c.printed, p.text())
			}
		})
	}
}

// expectStarted checks the daemon's arguments and what it inherited.
func (f *fixture) expectStarted(s started) {
	f.t.Helper()
	f.expect("arguments", s.value("args="), "no-daemon")
	f.expect("blocked signals", s.value("SigBlk:"), "0000000000000000")
	f.expect("ignored signals", s.value("SigIgn:"), "0000000000000000")
	// 3 is ls's own, open on the directory it lists.
	f.expect("open descriptors", strings.TrimSpace(s.value("fds=")), "0 1 2 3")
}

// hold takes the run lock for the rest of the test.
func hold(f *fixture) (release func()) {
	f.t.Helper()
	db, err := f.a.database()
	if err != nil {
		f.t.Fatal(err)
	}
	lock, err := db.Lock()
	if err != nil {
		f.t.Fatal(err)
	}
	release = func() { lock.Close() }
	f.t.Cleanup(release)
	return release
}

// unsettle leaves a journal beside the database, so that prepare has a reason to wait for whoever holds the lock.
func unsettle(f *fixture) {
	f.t.Helper()
	if err := os.WriteFile(f.db()+"-journal", []byte("left over"), 0o640); err != nil {
		f.t.Fatal(err)
	}
}

// blockSignal blocks a signal on this thread, which a child started from it inherits.
func blockSignal(t *testing.T, sig syscall.Signal) {
	t.Helper()
	runtime.LockOSThread()
	mask := uint64(1) << (sig - 1)
	set := func(how uintptr) {
		_, _, errno := syscall.RawSyscall6(syscall.SYS_RT_SIGPROCMASK, how, uintptr(unsafe.Pointer(&mask)), 0, 8, 0, 0)
		if errno != 0 {
			t.Fatal(errno)
		}
	}
	const block, unblock = 0, 1
	set(block)
	t.Cleanup(func() { set(unblock); runtime.UnlockOSThread() })
}

// ignoreSignal has this process, and so every child it starts, ignore a signal that Go itself leaves alone. A shell's
// trap cannot reach the real-time ones.
func ignoreSignal(t *testing.T, sig syscall.Signal) {
	t.Helper()
	var before sigaction
	if err := rtSigaction(int(sig), &sigaction{handler: 1}, &before); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rtSigaction(int(sig), &before, nil); err != nil {
			t.Error(err)
		}
	})
}

// A musl-built container runtime starts the image with signal 34 ignored; FTL must not inherit that.
func TestStartResetsAnIgnoredLibcSignal(t *testing.T) {
	ignoreSignal(t, 34)
	var now sigaction
	if err := rtSigaction(34, nil, &now); err != nil || now.handler != 1 {
		t.Fatalf("signal 34 is not ignored here, so this would prove nothing: handler %d, %v", now.handler, err)
	}
	f := newFixture(t)
	stub, report := stubFTL(t)
	f.a.ftl = stub
	p := f.command(testConfig{}, "start").start(t)
	t.Cleanup(func() { killAll(filepath.Dir(stub)); killAll(f.a.dir) })
	f.expectStarted(stubReport(t, report))
	p.wait(t, 30*time.Second)
}

// A SIGHUP asks a running FTL to reload. One that comes before FTL is there must not end the container.
func TestSIGHUPDuringStart(t *testing.T) {
	f := newFixture(t)
	stub, report := stubFTL(t)
	f.a.ftl = stub
	f.create()
	unsettle(f)
	release := hold(f)
	p := f.command(testConfig{LockWait: time.Minute}, "start").start(t)
	t.Cleanup(func() { killAll(filepath.Dir(stub)); killAll(f.a.dir) })
	until(t, "prepare to be running", 30*time.Second, func() bool { return len(processes(f.a.dir)) >= 2 })
	if err := p.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	release()
	until(t, "FTL to start despite the SIGHUP", 30*time.Second, func() bool {
		_, err := os.Stat(report)
		return err == nil
	})
}

// What FTL gets: the full path as argv[0], the environment as it was given, default signals, no descriptors, the
// limits of the start and the first run as its child.
func TestStartHandsFTLACleanProcess(t *testing.T) {
	f := newFixture(t)
	stub, report := stubFTL(t)
	f.a.ftl = stub
	f.create()
	// The database has no update yet, so the first run has work and waits for this list.
	f.hang("/l")
	f.lists(listRow{id: 1, path: "/l"})
	f.setenv("FTLCONF_dns_upstreams", "192.0.2.53")
	f.setenv("ODD_ONE", "a b=c")

	blockSignal(t, syscall.SIGUSR2)
	p := f.command(testConfig{}, "start")
	trace := filepath.Join(t.TempDir(), "trace")
	// The shell leaves signals ignored: SIGHUP as nohup would, SIGTERM, and SIGTTOU, which Go leaves alone. strace records the exec as the kernel got it.
	given := p.cmd.Env
	inner := append([]string{p.cmd.Path}, p.cmd.Args[1:]...)
	p.cmd.Path = "/bin/sh"
	p.cmd.Args = append([]string{"sh", "-c", `trap "" HUP TERM TTOU; ulimit -S -n 777; exec "$@"`, "sh",
		"/usr/bin/strace", "-f", "-qq", "-s", "4096", "-e", "trace=execve", "-e", "signal=none", "-o", trace}, inner...)
	p.start(t)
	t.Cleanup(func() { killAll(filepath.Dir(stub)); killAll(f.a.dir) })
	s := stubReport(t, report)

	f.expectStarted(s)
	f.expect("descriptor limit", s.value("nofile="), "777")
	for _, want := range given {
		if !contains(s.env, want) {
			t.Errorf("FTL's environment lacks %q", want)
		}
	}
	for _, got := range s.env {
		// The shell and strace in front add their own.
		if name, _, _ := strings.Cut(got, "="); !contains(given, got) && !contains([]string{"PWD", "SHLVL", "OLDPWD", "_"}, name) {
			t.Errorf("FTL's environment has %q, which the start did not get", got)
		}
	}
	calls, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("execve(%q, [%q, \"no-daemon\"]", stub, stub); !strings.Contains(string(calls), want) {
		t.Errorf("FTL was not started as %s:\n%s", want, calls)
	}
	f.expect("children of FTL", s.children(), "pihole first-run")
	recorded, err := readSmall(f.a.recordedPath())
	if err != nil {
		t.Fatal(err)
	}
	f.expect("recorded files.gravity", recorded, f.db())
	// Its output still reaches the container's log after the exec.
	until(t, "the first run's output", 30*time.Second, func() bool { return strings.Contains(p.text(), "Target:") })
}

func contains(list []string, value string) bool {
	for _, l := range list {
		if l == value {
			return true
		}
	}
	return false
}

// A prepare that takes too long is left to finish as FTL's child.
func TestStartLeavesASlowPrepareRunning(t *testing.T) {
	f := newFixture(t)
	stub, report := stubFTL(t)
	f.a.ftl = stub
	release := hold(f)
	p := f.command(testConfig{PrepareWait: 300 * time.Millisecond, LockWait: time.Minute}, "start").start(t)
	t.Cleanup(func() { killAll(filepath.Dir(stub)); killAll(f.a.dir) })
	s := stubReport(t, report)
	f.expectStarted(s)
	if !strings.Contains(s.children(), "pihole prepare") {
		t.Errorf("prepare is not a child of FTL: %q", s.children())
	}
	release()
	until(t, "the abandoned prepare to create the database", 30*time.Second, func() bool {
		return strings.Contains(p.text(), "Created a new gravity database")
	})
}

// A first run must not run beside a prepare that still holds the lock.
func TestFirstRunWaitsForPrepare(t *testing.T) {
	f := newFixture(t)
	stub, report := stubFTL(t)
	f.a.ftl = stub
	f.create()
	f.body("/l", "a.example\n")
	f.lists(listRow{id: 1, path: "/l"})
	unsettle(f)
	hold(f)
	p := f.command(testConfig{PrepareWait: 100 * time.Millisecond, LockWait: time.Minute}, "start").start(t)
	t.Cleanup(func() { killAll(filepath.Dir(stub)); killAll(f.a.dir) })
	stubReport(t, report)
	until(t, "the first run to meet the lock", 30*time.Second, func() bool {
		return strings.Contains(p.text(), "Another gravity run is in progress")
	})
	if strings.Contains(p.text(), "Target:") {
		t.Errorf("the first run went ahead without the lock:\n%s", p.text())
	}
}

// A container stopped during start-up must stop, and not go on to start FTL.
func TestSIGTERMBeforeExec(t *testing.T) {
	f := newFixture(t)
	stub, report := stubFTL(t)
	f.a.ftl = stub
	f.create()
	unsettle(f)
	hold(f)
	p := f.command(testConfig{LockWait: time.Minute}, "start").start(t)
	until(t, "prepare to be running", 30*time.Second, func() bool { return len(processes(f.a.dir)) >= 2 })
	time.Sleep(200 * time.Millisecond)
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if code := p.wait(t, 9*time.Second); code != 0 {
		t.Errorf("exit %d, want 0:\n%s", code, p.text())
	}
	if _, err := os.Stat(report); err == nil {
		t.Errorf("FTL was started after the stop request:\n%s", p.text())
	}
}
