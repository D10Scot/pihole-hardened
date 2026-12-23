package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
)

// fakeClock moves only when waited on.
type fakeClock struct {
	now   time.Time
	waits []time.Duration
	// onWait runs while the program waits.
	onWait func(n int)
	// ended, once set, makes every further wait last for ever.
	ended bool
}

func (c *fakeClock) Now() time.Time { return c.now }

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.waits = append(c.waits, d)
	if c.onWait != nil {
		c.onWait(len(c.waits))
	}
	if c.ended {
		return nil
	}
	c.now = c.now.Add(d)
	ready := make(chan time.Time, 1)
	ready <- c.now
	return ready
}

// runSchedule runs a scheduler whose attempts end as listed, and returns the waits before each attempt.
func runSchedule(lastSuccess time.Duration, results ...error) (waits []time.Duration, successes int) {
	clock := &fakeClock{now: time.Unix(1_800_000_000, 0)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	s := schedule{
		clock:    clock,
		swapping: func() bool { return false },
		stopWait: time.Second,
		jitter:   func() time.Duration { return 7 * time.Minute },
		attempt: func(context.Context) error {
			err := results[n]
			n++
			return err
		},
		succeeded: func(time.Time) { successes++ },
		retrying:  func(error, time.Duration) {},
	}
	// The wait after the last attempt ends the loop.
	clock.onWait = func(w int) {
		if w > len(results) {
			clock.ended = true
			cancel()
		}
	}
	var last time.Time
	if lastSuccess > 0 {
		last = clock.now.Add(-lastSuccess)
	}
	s.run(ctx, last)
	return clock.waits, successes
}

func TestSchedule(t *testing.T) {
	fail := errors.New("no")
	week7 := week + 7*time.Minute
	for name, c := range map[string]struct {
		last    time.Duration
		results []error
		waits   []time.Duration
	}{
		"never updated: at once":         {0, []error{nil}, []time.Duration{0, week7}},
		"updated two hours ago: at once": {2 * time.Hour, []error{nil}, []time.Duration{0, week7}},
		"updated half an hour ago: in a week": {30 * time.Minute, []error{nil},
			[]time.Duration{week7 - 30*time.Minute, week7}},
		"backoff doubles to six hours": {0, []error{fail, fail, fail, fail, fail, fail, fail, fail, fail},
			[]time.Duration{0, 5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, 80 * time.Minute,
				160 * time.Minute, 320 * time.Minute, 6 * time.Hour, 6 * time.Hour}},
		"success resets the backoff": {0, []error{fail, fail, nil, fail},
			[]time.Duration{0, 5 * time.Minute, 10 * time.Minute, week7, 5 * time.Minute}},
		"a busy lock is not a failure": {0, []error{fail, gravdb.ErrBusy, gravdb.ErrBusy, fail},
			[]time.Duration{0, 5 * time.Minute, busyRetry, busyRetry, 10 * time.Minute}},
	} {
		waits, successes := runSchedule(c.last, c.results...)
		if !slices.Equal(waits, c.waits) {
			t.Errorf("%s: waited %v, want %v", name, waits, c.waits)
		}
		want := 0
		for _, r := range c.results {
			if r == nil {
				want++
			}
		}
		if successes != want {
			t.Errorf("%s: recorded %d successes, want %d", name, successes, want)
		}
	}
}

// stopped starts a schedule whose one attempt ignores the stop until released, stops it, and reports whether it
// returned before the attempt did.
func stopped(t *testing.T, swapping bool) (returnedEarly bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	release, began, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	s := schedule{
		clock:     systemClock{},
		swapping:  func() bool { return swapping },
		stopWait:  100 * time.Millisecond,
		jitter:    func() time.Duration { return 0 },
		succeeded: func(time.Time) {},
		retrying:  func(error, time.Duration) {},
		attempt: func(context.Context) error {
			close(began)
			<-release
			return nil
		},
	}
	go func() { s.run(ctx, time.Time{}); close(returned) }()
	<-began
	cancel()
	select {
	case <-returned:
		return true
	case <-time.After(time.Second):
	}
	close(release)
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("the scheduler did not return after the attempt did")
	}
	return false
}

func TestShutdownAbandonsWhatDoesNotStop(t *testing.T) {
	if !stopped(t, false) {
		t.Error("shutdown waited for an attempt that was not swapping")
	}
}

func TestShutdownFinishesASwap(t *testing.T) {
	if stopped(t, true) {
		t.Error("shutdown left a swap unfinished")
	}
}

// The scheduler as a process: SIGTERM during a download stops it, with its children, inside five seconds.
func TestSchedulerStopsOnSIGTERM(t *testing.T) {
	f := newFixture(t)
	f.create()
	requested := make(chan struct{}, 1)
	f.serve("/l", hangAfter(requested))
	f.lists(listRow{id: 1, path: "/l"})
	p := f.command(testConfig{}, "scheduler").start(t)
	select {
	case <-requested:
	case <-time.After(30 * time.Second):
		t.Fatalf("no download:\n%s", p.text())
	}
	began := time.Now()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if code := p.wait(t, 5*time.Second); code != 0 {
		t.Errorf("exit %d:\n%s", code, p.text())
	}
	t.Logf("stopped in %s", time.Since(began))
	if left := processes(f.a.dir); len(left) != 0 {
		t.Errorf("processes left: %v", left)
	}
	if !strings.Contains(p.text(), "Scheduler stopped") {
		t.Errorf("output:\n%s", p.text())
	}
}

// A real run by the scheduler leaves a state that health accepts, and records the success.
func TestSchedulerRecordsItsSuccess(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.body("/l", "a.example\n")
	f.lists(listRow{id: 1, path: "/l"})
	p := f.command(testConfig{}, "scheduler").start(t)
	defer p.cmd.Process.Kill()
	state := func() (h health) {
		content, _ := readSmall(f.a.healthPath())
		_ = json.Unmarshal([]byte(content), &h)
		return h
	}
	until(t, "the success to be recorded", 30*time.Second, func() bool { return state().LastSuccess > 0 })
	f.out.reset()
	if code := f.a.main([]string{"scheduler-health"}); code != 0 || !strings.Contains(f.out.String(), "last successful") {
		t.Errorf("health: %d %q", code, f.out)
	}
	if err := p.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = p.cmd.Wait()
	f.out.reset()
	if code := f.a.main([]string{"scheduler-health"}); code != 1 || !strings.Contains(f.out.String(), "not running") {
		t.Errorf("health after the scheduler is gone: %d %q", code, f.out)
	}
}

func TestSchedulerHealth(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		change  func(*health)
		healthy bool
	}{
		"just started":                      {func(*health) {}, true},
		"started two hours ago, no success": {func(h *health) { h.Started -= 7200 }, false},
		"success seven days ago":            {func(h *health) { h.Started -= 30 * 86400; h.LastSuccess = now.Add(-7 * 24 * time.Hour).Unix() }, true},
		"success in the future":             {func(h *health) { h.Started -= 30 * 86400; h.LastSuccess = now.Add(24 * time.Hour).Unix() }, false},
		"started in the future":             {func(h *health) { h.Started += 7200 }, false},
		"success nine days ago":             {func(h *health) { h.Started -= 30 * 86400; h.LastSuccess = now.Add(-9 * 24 * time.Hour).Unix() }, false},
		// The PID is 1 in every start of the container, the start time of the process is not.
		"left by an earlier start": {func(h *health) { h.PIDStart = "1" }, false},
		"left before a reboot":     {func(h *health) { h.Boot = "earlier" }, false},
	} {
		a := production()
		a.stateDir = t.TempDir()
		var printed recorder
		a.out = newPrinter(&printed)
		h := a.newHealth(time.Time{})
		c.change(&h)
		if err := a.saveHealth(h); err != nil {
			t.Fatal(err)
		}
		if code := a.health(); (code == 0) != c.healthy {
			t.Errorf("%s: exit %d, output %q", name, code, printed.String())
		}
	}
	a := production()
	a.stateDir = t.TempDir()
	a.out = newPrinter(&recorder{})
	if a.health() != 1 {
		t.Error("healthy without any state")
	}
}

// firstRunFixture is a database with one list that cannot be downloaded, and a clock of our own.
func firstRunFixture(t *testing.T) (*fixture, *fakeClock) {
	f := newFixture(t)
	f.create()
	f.lists(listRow{id: 1, path: "/l"})
	clock := &fakeClock{now: time.Now()}
	f.a.clock = clock
	return f, clock
}

func TestFirstRunReleasesLockBetweenAttempts(t *testing.T) {
	f, clock := firstRunFixture(t)
	db, err := f.a.database()
	if err != nil {
		t.Fatal(err)
	}
	clock.onWait = func(n int) {
		lock, err := db.Lock()
		if err != nil {
			t.Fatalf("between attempts %d and %d the lock is not free: %v", n, n+1, err)
		}
		lock.Close()
		if n == 2 {
			f.body("/l", "a.example\n")
		}
	}
	if code := f.a.firstRun(); code != 0 {
		t.Fatalf("exit %d:\n%s", code, f.out)
	}
	if want := []time.Duration{10 * time.Second, 20 * time.Second}; !slices.Equal(clock.waits, want) {
		t.Errorf("waited %v, want %v", clock.waits, want)
	}
	f.expect("domains", f.domains("gravity"), "a.example")
}

func TestFirstRunGivesUpAfterAnHour(t *testing.T) {
	f, clock := firstRunFixture(t)
	began := clock.now
	if code := f.a.firstRun(); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if total := clock.now.Sub(began); total > time.Hour || total < 50*time.Minute {
		t.Errorf("tried for %s", total)
	}
	if longest := slices.Max(clock.waits); longest != 5*time.Minute || clock.waits[0] != 10*time.Second {
		t.Errorf("waits %v, want 10 s to 5 min", clock.waits)
	}
}

func TestFirstRunExitsWhenReady(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.mustUpdate()
	// With the lock taken, anything but leaving at once would wait.
	hold(f)
	clock := &fakeClock{now: time.Now()}
	f.a.clock = clock
	f.out.reset()
	if code := f.a.firstRun(); code != 0 || len(clock.waits) != 0 || f.out.String() != "" {
		t.Errorf("exit %d, waits %v, output %q", code, clock.waits, f.out)
	}
}

// A container that came up before its network: the first run gives up, and the next start fills the database.
func TestFirstRunTriesAgainAtTheNextStartWhileNothingIsBlocked(t *testing.T) {
	f, clock := firstRunFixture(t)
	if code := f.a.firstRun(); code != 1 {
		t.Fatalf("exit %d with the network down", code)
	}
	for _, want := range []string{
		"No list could be downloaded. Trying again in 10s, at ",
		"tried again at the next start",
	} {
		if !strings.Contains(f.out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, f.out)
		}
	}
	f.expect("an update time although nothing is blocked",
		f.sql("SELECT count(*) FROM info WHERE property = 'updated';"), "1")

	f.body("/l", "a.example\n")
	f.out.reset()
	clock.waits = nil
	if code := f.a.firstRun(); code != 0 {
		t.Fatalf("exit %d:\n%s", code, f.out)
	}
	f.expect("domains", f.domains("gravity"), "a.example")

	// Now it blocks: the start after that leaves at once, whatever the lists do.
	hold(f)
	f.out.reset()
	if code := f.a.firstRun(); code != 0 || f.out.String() != "" {
		t.Errorf("a filled database was updated again: exit %d, output %q", code, f.out)
	}
}

// The scheduler's log says why it will try again, and an empty database is not taken for a recent success.
func TestSchedulerSaysItWillRetry(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.lists(listRow{id: 1, path: "/l"})
	f.mustUpdate() // downloads nothing, and sets the update time
	p := f.command(testConfig{}, "scheduler").start(t)
	defer p.cmd.Process.Kill()
	until(t, "the scheduler to announce a retry", 30*time.Second, func() bool {
		return strings.Contains(p.text(), "No list could be downloaded. Trying again in 5m0s, at ")
	})
}

// An old database that already has an update time is still not ready: FTL cannot use its schema.
func TestFirstRunCompletesAnUnfinishedUpgrade(t *testing.T) {
	f := newFixture(t)
	f.oldDatabase()
	f.sql("INSERT OR REPLACE INTO info (property, value) VALUES ('updated', 1700000000); DELETE FROM adlist;")
	f.a.clock = &fakeClock{now: time.Now()}
	if code := f.a.firstRun(); code != 0 {
		t.Fatalf("exit %d:\n%s", code, f.out)
	}
	f.expect("version", f.sql("SELECT value FROM info WHERE property = 'version';"), "21")
}

func (f *fixture) oldDatabase() {
	f.t.Helper()
	script, err := os.ReadFile(filepath.Join("internal", "gravdb", "testdata", "v1.sql"))
	if err != nil {
		f.t.Fatal(err)
	}
	f.sql(string(script))
}

func TestPrepareUpgrades(t *testing.T) {
	f := newFixture(t)
	f.oldDatabase()
	if code := f.a.prepare(); code != 0 {
		t.Fatalf("exit %d:\n%s", code, f.out)
	}
	f.expect("version", f.sql("SELECT value FROM info WHERE property = 'version';"), "21")
	if left, _ := filepath.Glob(filepath.Join(f.a.dir, "gravity.db_temp*")); len(left) != 0 {
		t.Errorf("left behind: %q", left)
	}
}

// Reading an empty database, SQLite deletes the journal beside it, which may be all that is left of the database.
func TestEmptyDatabaseIsNotOpened(t *testing.T) {
	f := newFixture(t)
	journal := f.db() + "-journal"
	for path, content := range map[string]string{f.db(): "", journal: "what is left"} {
		if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	state, err := f.a.state(context.Background())
	if err != nil || state.ready() {
		t.Errorf("state %+v, %v; want not ready", state, err)
	}
	if _, err := os.Stat(journal); err != nil {
		t.Errorf("reading the empty database removed its journal: %v", err)
	}
}

func TestFirstUpstream(t *testing.T) {
	const toml = "[dns]\nupstreams = [\"9.9.9.9#5353\", \"1.1.1.1\"]\n"
	for name, c := range map[string]struct{ toml, env, want string }{
		"nothing":                         {"", "", ""},
		"empty volume, semicolons":        {"", "192.0.2.1#53;192.0.2.2", "192.0.2.1#53"},
		"empty volume, newlines":          {"", "\n192.0.2.3\n192.0.2.4", "192.0.2.3"},
		"empty volume, leading separator": {"", ";; 192.0.2.5 ;192.0.2.6", "192.0.2.5"},
		"pihole.toml":                     {toml, "", "9.9.9.9#5353"},
	} {
		f := newFixture(t)
		f.setenv("FTLCONF_dns_upstreams", c.env)
		if c.toml != "" {
			// FTL reads /etc/pihole wherever the fixture's directory is, so a stand-in answers as FTL would for this
			// file. The program itself only asks whether the file is there.
			if err := os.WriteFile(filepath.Join(f.a.dir, "pihole.toml"), []byte(c.toml), 0o640); err != nil {
				t.Fatal(err)
			}
			f.a.ftl = scriptFTL(t, `[ "$1 $3" = "--config dns.upstreams" ] && { echo "[ 9.9.9.9#5353, 1.1.1.1 ]"; exit 0; }`)
		}
		got, err := f.a.firstUpstream(context.Background())
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v; want %q", name, got, err, c.want)
		}
	}
}

func TestUnusableUpstreamSaysSo(t *testing.T) {
	for _, value := range []string{"", "https://dns.example/query", "1.2.3.4#notaport"} {
		f := newFixture(t)
		f.setenv("FTLCONF_dns_upstreams", value)
		if r := f.a.fallbackResolver(context.Background()); r != nil {
			t.Errorf("%q gave a resolver", value)
		}
		if n := strings.Count(f.out.String(), "No fallback DNS server"); n != 1 {
			t.Errorf("%q: %d lines saying there is no fallback: %q", value, n, f.out)
		}
	}
}

func TestUnsupportedCommands(t *testing.T) {
	for _, args := range [][]string{nil, {"status"}, {"-g", "-r", "recreate"}, {"-g", "-n"}, {"scheduler", "now"}} {
		f := newFixture(t)
		code := f.a.main(args)
		out := f.out.String()
		if code != 1 || strings.Count(out, "\n") != 1 || !strings.Contains(out, "not supported by this image") {
			t.Errorf("%q: exit %d, output %q", args, code, out)
		}
	}
}

func TestPanicIsAFailure(t *testing.T) {
	f := newFixture(t)
	f.a.sql = panicFS{}
	if code := f.a.main([]string{"prepare"}); code != 1 || !strings.Contains(f.out.String(), "Internal error: scripts broke") {
		t.Errorf("exit %d, output %q", code, fmt.Sprint(f.out))
	}
}
