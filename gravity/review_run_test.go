package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// scriptFTL is a pihole-FTL that runs prelude and then, unless that ended it, the real one.
func scriptFTL(t *testing.T, prelude string) string {
	t.Helper()
	withholdDescriptors(t)
	binary := filepath.Join(t.TempDir(), "pihole-FTL")
	script := "#!/bin/sh\n" + prelude + "\nexec " + realFTL() + " \"$@\"\n"
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return binary
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// An update from cached copies alone writes info.updated too. A scheduler started soon after must not take it, or a time
// in the future, for a success and wait a week.
func TestSchedulerTrustsOnlyARealSuccess(t *testing.T) {
	for name, c := range map[string]struct {
		spoil   func(*fixture)
		updates bool
	}{
		"downloaded a minute ago": {func(*fixture) {}, false},
		"only cached copies": {func(f *fixture) {
			f.serve("/l", nil)
			f.mustUpdate()
			f.expect("status", f.statuses(), "1:3:1")
		}, true},
		"a time in the future": {func(f *fixture) {
			f.sql("UPDATE info SET value = value + 86400 WHERE property = 'updated';")
		}, true},
		// Everything a success asks for is there, but FTL cannot use the database as it is.
		"an older schema": {func(f *fixture) {
			f.sql("UPDATE info SET value = '20' WHERE property = 'version';")
		}, true},
		"no list enabled": {func(f *fixture) {
			f.sql("UPDATE adlist SET enabled = 0, status = 3;")
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.create()
			f.body("/l", "a.example\n")
			f.lists(listRow{id: 1, path: "/l"})
			f.mustUpdate()
			c.spoil(f)
			// No attempt succeeds, so the state file keeps what the scheduler made of the database at its start.
			f.serve("/l", nil)
			p := f.command(testConfig{}, "scheduler").start(t)
			defer func() { _ = p.cmd.Process.Kill(); _ = p.cmd.Wait() }()
			until(t, "the scheduler's state", 30*time.Second, func() bool { return exists(f.a.healthPath()) })
			content, err := readSmall(f.a.healthPath())
			if err != nil {
				t.Fatal(err)
			}
			if counted := strings.Contains(content, "last_success"); counted == c.updates {
				t.Errorf("the start counts a success: %v, want %v: %s", counted, !c.updates, content)
			}
			if c.updates {
				until(t, "an update at start", 10*time.Second, func() bool { return strings.Contains(p.text(), "Neutrino") })
				return
			}
			time.Sleep(time.Second)
			if strings.Contains(p.text(), "Neutrino") {
				t.Errorf("updated again at once:\n%s", p.text())
			}
		})
	}
}

// The scheduler may hold the lock for half an hour. A database FTL can use is then no reason to delay it.
func TestPrepareDoesNotWaitForAnUpdateOfAUsableDatabase(t *testing.T) {
	for name, c := range map[string]struct {
		spoil func(*fixture)
		waits bool
	}{
		"usable": {func(*fixture) {}, false},
		"a journal beside it": {func(f *fixture) {
			if err := os.WriteFile(f.db()+"-journal", []byte("left over"), 0o640); err != nil {
				f.t.Fatal(err)
			}
		}, true},
		"an older version": {func(f *fixture) { f.sql("UPDATE info SET value = 20 WHERE property = 'version';") }, true},
		"unreadable": {func(f *fixture) {
			if err := os.WriteFile(f.db(), []byte(strings.Repeat("not a database ", 100)), 0o640); err != nil {
				f.t.Fatal(err)
			}
		}, true},
		"missing": {func(f *fixture) {
			if err := os.Remove(f.db()); err != nil {
				f.t.Fatal(err)
			}
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.create()
			c.spoil(f)
			hold(f)
			clock := &fakeClock{now: time.Now()}
			f.a.clock = clock
			code := f.a.prepare()
			if waited := len(clock.waits) > 0; waited != c.waits {
				t.Errorf("waited %d times for the lock, want waiting %v:\n%s", len(clock.waits), c.waits, f.out)
			}
			if (code != 0) != c.waits {
				t.Errorf("exit %d:\n%s", code, f.out)
			}
		})
	}
}

// Without its state file the scheduler is only unhealthy, which is no reason to stop updating.
func TestSchedulerWithoutItsStateFileStillUpdates(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.body("/l", "a.example\n")
	f.lists(listRow{id: 1, path: "/l"})
	// Root may write into any directory, but not into what is no directory.
	f.a.stateDir = filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f.a.stateDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	p := f.command(testConfig{}, "scheduler").start(t)
	defer func() { _ = p.cmd.Process.Kill(); _ = p.cmd.Wait() }()
	until(t, "an update", 20*time.Second, func() bool { return strings.Contains(p.text(), "Done.") })
	if !strings.Contains(p.text(), "Could not write the scheduler's state") {
		t.Errorf("no warning:\n%s", p.text())
	}
}

// A stop that arrives while FTL is asked for files.gravity ends the start at once: no first run, no FTL.
func TestSIGTERMWhileTheSettingIsRead(t *testing.T) {
	f := newFixture(t)
	marks := t.TempDir()
	reading, started := filepath.Join(marks, "reading"), filepath.Join(marks, "started")
	f.a.ftl = scriptFTL(t, `[ "$1" = no-daemon ] && { : > `+started+`; exit 0; }
[ "$1" = --config ] && { echo asked >> `+reading+`; exec sleep 30; }`)
	// Without pihole.toml the variable would be read instead of asking FTL.
	f.setenv("FTLCONF_files_gravity", "")
	p := f.command(testConfig{}, "start").start(t)
	t.Cleanup(func() { killAll(filepath.Dir(f.a.ftl)); killAll(marks) })
	until(t, "the setting to be read", 30*time.Second, func() bool { return exists(reading) })
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if code := p.wait(t, 9*time.Second); code != 0 {
		t.Errorf("exit %d, want 0:\n%s", code, p.text())
	}
	time.Sleep(2 * time.Second)
	// A first update started all the same would ask for the setting too.
	asked, err := os.ReadFile(reading)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(asked), "asked"); n != 1 {
		t.Errorf("the setting was asked for %d times, want once: a first update was started:\n%s", n, p.text())
	}
	if exists(started) {
		t.Errorf("FTL was started after the stop request:\n%s", p.text())
	}
}

func TestStartSaysThatItIgnoresArguments(t *testing.T) {
	f := newFixture(t)
	stub, report := stubFTL(t)
	f.a.ftl = stub
	p := f.command(testConfig{}, "start", "no-daemon", "--debug").start(t)
	t.Cleanup(func() { killAll(filepath.Dir(stub)); killAll(f.a.dir) })
	s := stubReport(t, report)
	f.expectStarted(s)
	p.wait(t, 30*time.Second)
	if !strings.Contains(p.text(), "are ignored: no-daemon --debug") {
		t.Errorf("nothing says that the arguments were dropped:\n%s", p.text())
	}
}

// An old record would keep refusing updates, or allow them, for a setting that may have changed.
func TestUnreadableSettingLeavesNoRecord(t *testing.T) {
	f := newFixture(t)
	f.a.ftl = scriptFTL(t, `[ "$1" = --config ] && exit 3`)
	f.setenv("FTLCONF_files_gravity", "")
	if err := os.WriteFile(f.a.recordedPath(), []byte("/elsewhere/gravity.db"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := f.a.recordDatabasePath(context.Background()); err == nil {
		t.Error("no error although FTL failed")
	}
	if exists(f.a.recordedPath()) {
		t.Error("the record of an earlier start is still there")
	}
}
