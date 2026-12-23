package main

import (
	"encoding/binary"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The volume is writable by FTL, so root must not work in it: a link planted there would lead it elsewhere.
func TestRefusesRoot(t *testing.T) {
	if got := production().uid(); got != os.Geteuid() {
		t.Fatalf("production takes the user to be %d, it is %d", got, os.Geteuid())
	}
	for _, args := range [][]string{{"prepare"}, {"-g"}, {"-g", "-f"}, {"updateGravity"}, {"first-run"}, {"scheduler"}} {
		f := newFixture(t)
		f.a.uid = func() int { return 0 }
		if code := f.a.main(args); code != 1 || !strings.Contains(f.out.String(), "as root") ||
			!strings.Contains(f.out.String(), "65532") || strings.Count(f.out.String(), "\n") != 1 {
			t.Errorf("%q: exit %d, output %q", args, code, f.out)
		}
		if left, err := os.ReadDir(f.a.dir); err != nil || len(left) != 0 {
			t.Errorf("%q wrote into the directory: %v, %v", args, left, err)
		}
	}
}

// The same with nothing put in the place of the real user, and start must still bring up FTL.
func TestStartAsRootStillStartsFTL(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, which the image build's tests are")
	}
	f := newFixture(t)
	stub, report := stubFTL(t)
	f.a.ftl = stub
	p := f.command(testConfig{Root: true}, "start").start(t)
	t.Cleanup(func() { killAll(f.a.dir) })
	stubReport(t, report)
	until(t, "both refusals", 20*time.Second, func() bool { return strings.Count(p.text(), "as root") == 2 })
	if exists(f.db()) {
		t.Error("a database was created as root")
	}
}

func TestBrokenCopyCostsExactlyOneRun(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.body("/l", "poison.example\n")
	f.body("/m", "good.example\n")
	f.lists(listRow{id: 1, path: "/l"}, listRow{id: 2, path: "/m"})
	f.mustUpdate()

	// From now the parser dies on that copy, and the list cannot be downloaded.
	f.a.ftl = scriptFTL(t, `[ "$2" = checkList ] && grep -q poison "$3" && kill -SEGV $$`)
	f.serve("/l", nil)
	if _, err := f.update(); err == nil || strings.Contains(f.out.String(), "Done.") {
		t.Fatalf("the run with the broken copy did not fail: %v\n%s", err, f.out)
	}
	f.expect("the old database", f.domains("gravity"), "good.example poison.example")
	report := f.mustUpdate()
	if report.Failed != 1 || !strings.Contains(f.out.String(), "no cached list available") {
		t.Errorf("the next run did not go on without the copy: %+v\n%s", report, f.out)
	}
	f.expect("domains", f.domains("gravity"), "good.example")
}

func TestSlowParserFailsOnlyThatList(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.body("/l", "sleepme.example\n")
	f.body("/m", "good.example\n")
	f.lists(listRow{id: 1, path: "/l"}, listRow{id: 2, path: "/m"})
	f.a.ftl = scriptFTL(t, `[ "$2" = checkList ] && grep -q sleepme "$3" && exec sleep 60`)
	f.a.timing.check = 2 * time.Second
	began := time.Now()
	defer func() {
		if took := time.Since(began); took > 40*time.Second {
			t.Errorf("took %s: the check's own limit did not end the parser", took)
		}
	}()
	if report := f.mustUpdate(); report.Failed != 1 || report.Downloaded != 1 {
		t.Errorf("report %+v\n%s", report, f.out)
	}

	// The same with a good copy from before: a timeout is no reason to delete it.
	f.a.ftl = realFTL()
	f.mustUpdate()
	f.a.ftl = scriptFTL(t, `[ "$2" = checkList ] && grep -q sleepme "$3" && exec sleep 20`)
	f.serve("/l", nil)
	if report := f.mustUpdate(); report.Failed != 1 {
		t.Errorf("report %+v\n%s", report, f.out)
	}
	f.a.ftl = realFTL()
	if report := f.mustUpdate(); report.Cached != 1 {
		t.Errorf("the copy did not survive a timeout: %+v\n%s", report, f.out)
	}
}

// stuckCopy is a database whose first list has a good copy that the parser does not get through in time, and cannot
// be downloaded either.
func stuckCopy(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.create()
	f.body("/l", "sleepme.example\n")
	f.body("/m", "good.example\n")
	f.lists(listRow{id: 1, path: "/l"}, listRow{id: 2, path: "/m"})
	f.mustUpdate()
	f.serve("/l", nil)
	f.a.ftl = scriptFTL(t, `[ "$2" = checkList ] && grep -q sleepme "$3" && exec sleep 20`)
	return f
}

func TestSchedulerRetriesAnUnusedCopy(t *testing.T) {
	f := stuckCopy(t)
	f.sql("DELETE FROM info WHERE property = 'updated';")
	p := f.command(testConfig{Check: time.Second}, "scheduler").start(t)
	defer func() { _ = p.cmd.Process.Kill(); _ = p.cmd.Wait() }()
	until(t, "a retry", 30*time.Second, func() bool {
		return strings.Contains(p.text(), "The cached copy of a list could not be used. Trying again in 5m0s")
	})
}

func TestFirstRunRetriesAnUnusedCopy(t *testing.T) {
	f := stuckCopy(t)
	f.sql("DELETE FROM info WHERE property = 'updated';")
	f.a.timing.check = 500 * time.Millisecond
	clock := &fakeClock{now: time.Now()}
	// Two attempts show it; the rest of the hour would take as many seconds each.
	clock.onWait = func(n int) {
		if n == 2 {
			clock.now = clock.now.Add(time.Hour)
		}
	}
	f.a.clock = clock
	if code := f.a.firstRun(); code != 1 || len(clock.waits) < 2 {
		t.Errorf("exit %d after %d waits:\n%s", code, len(clock.waits), f.out)
	}
}

func TestButtonGivesUpOnASlowListSooner(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.hang("/l")
	f.body("/m", "good.example\n")
	f.lists(listRow{id: 1, path: "/l"}, listRow{id: 2, path: "/m"})
	p := f.command(testConfig{ButtonList: time.Second}, "-g").start(t)
	if code := p.wait(t, 30*time.Second); code != 0 {
		t.Fatalf("exit %d:\n%s", code, p.text())
	}
	f.expect("statuses", f.statuses(), "1:4:0 2:1:1")
}

// A container that came up without its network has the copies and nothing new. The first run goes on trying.
func TestFirstRunGoesOnAfterCachedCopiesOnly(t *testing.T) {
	f, clock := firstRunFixture(t)
	f.body("/l", "a.example\n")
	f.mustUpdate()
	f.sql("DELETE FROM info WHERE property = 'updated';")
	f.serve("/l", nil)
	if code := f.a.firstRun(); code != 1 || len(clock.waits) < 2 {
		t.Errorf("exit %d after %d waits, with no list downloaded:\n%s", code, len(clock.waits), f.out)
	}
}

// dnsServer answers every A question with loopback and everything else with nothing.
func dnsServer(t *testing.T) (port string, asked func() []string) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	var mu sync.Mutex
	var names []string
	go func() {
		query := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(query)
			if err != nil {
				return
			}
			end, labels := 12, []string{}
			for end < n && query[end] != 0 {
				labels = append(labels, string(query[end+1:end+1+int(query[end])]))
				end += 1 + int(query[end])
			}
			end += 5
			isA := binary.BigEndian.Uint16(query[end-4:]) == 1
			mu.Lock()
			names = append(names, strings.Join(labels, "."))
			mu.Unlock()
			reply := []byte{query[0], query[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}
			reply = append(reply, query[12:end]...)
			if isA {
				reply[7] = 1
				reply = append(reply, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
			}
			_, _ = conn.WriteTo(reply, from)
		}
	}()
	_, port, err = net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port, func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(names) }
}

// A list host that the system resolver does not know is asked of the DNS server's first upstream.
func TestListHostResolvedThroughTheUpstream(t *testing.T) {
	port, asked := dnsServer(t)
	f := newFixture(t)
	f.create()
	f.body("/l", "a.example\n")
	f.lists(listRow{id: 1, path: strings.Replace(f.url("/l"), "127.0.0.1", "lists.test", 1)})
	f.setenv("PIHOLE_GRAVITY_ALLOW_HTTP_HOSTS", "lists.test")
	f.setenv("FTLCONF_dns_upstreams", "127.0.0.1#"+port)
	if report := f.mustUpdate(); report.Downloaded != 1 {
		t.Errorf("report %+v, upstream asked for %q\n%s", report, asked(), f.out)
	}
}

func TestForceAsksForTheListAgain(t *testing.T) {
	f := newFixture(t)
	f.create()
	var mu sync.Mutex
	var validators []string
	f.serve("/l", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		validators = append(validators, r.Header.Get("If-None-Match"))
		mu.Unlock()
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte("a.example\n"))
	})
	f.lists(listRow{id: 1, path: "/l"})
	for _, args := range [][]string{{"-g"}, {"-g"}, {"-g", "-f"}, {"-g", "--force"}} {
		p := f.command(testConfig{}, args...).start(t)
		if code := p.wait(t, time.Minute); code != 0 {
			t.Fatalf("%q: exit %d:\n%s", args, code, p.text())
		}
	}
	if want := []string{"", `"v1"`, "", ""}; !slices.Equal(validators, want) {
		t.Errorf("If-None-Match of the four runs: %q, want %q", validators, want)
	}
}

// FTL stops reading when the browser that pressed the button goes away. The run still finishes.
func TestButtonOutlivesItsReader(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.body("/l", "a.example\n")
	f.lists(listRow{id: 1, path: "/l"})
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	read.Close()
	p := f.command(testConfig{}, "-g")
	p.cmd.Stdout = write
	p.start(t)
	write.Close()
	if code := p.wait(t, time.Minute); code != 0 {
		t.Fatalf("exit %d:\n%s", code, p.text())
	}
	f.expect("domains", f.domains("gravity"), "a.example")
}

func TestSchedulerSurvivesAPanic(t *testing.T) {
	f := newFixture(t)
	f.create()
	p := f.command(testConfig{PanicInScheduler: true}, "scheduler").start(t)
	defer func() { _ = p.cmd.Process.Kill(); _ = p.cmd.Wait() }()
	until(t, "a retry after the panic", 20*time.Second, func() bool {
		return strings.Contains(p.text(), "Internal error: scripts broke") && strings.Contains(p.text(), "Trying again in")
	})
	if err := p.cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Errorf("the scheduler is gone: %v", err)
	}
}

// The children's errors, a crash above all, belong in the container's log.
func TestStartKeepsItsChildrensStderr(t *testing.T) {
	f := newFixture(t)
	stub, report := stubFTL(t)
	f.a.ftl = stub
	p := f.command(testConfig{Complain: true}, "start").start(t)
	t.Cleanup(func() { killAll(f.a.dir) })
	stubReport(t, report)
	if !strings.Contains(p.text(), "a complaint on stderr") {
		t.Errorf("prepare's stderr is lost:\n%s", p.text())
	}
}
