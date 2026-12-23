package main

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
	"github.com/D10Scot/pihole-hardened/gravity/internal/run"
)

func TestEndToEnd(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.body("/block", "# comment\n0.0.0.0 ads.example\ntracker.example\nnot a domain!\n")
	f.body("/allow", "good.example\n")
	f.body("/abp", "[Adblock Plus 2.0]\n||wide.example^\n@@||fine.example^\n")
	f.body("/disabled", "never.example\n")
	f.serve("/page", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<!DOCTYPE html><html><body>sign in</body></html>"))
	})
	f.lists(listRow{id: 1, path: "/block"}, listRow{id: 2, kind: 1, path: "/allow"}, listRow{id: 3, path: "/abp"},
		listRow{id: 4, path: "/disabled", disabled: true}, listRow{id: 5, path: "/missing"}, listRow{id: 6, path: "/page"})

	report := f.mustUpdate()

	f.expect("blocked domains", f.domains("gravity"), "ads.example tracker.example ||wide.example^")
	f.expect("allowed domains", f.domains("antigravity"), "good.example")
	f.expect("statuses", f.statuses(), "1:1:2 2:1:1 3:1:1 4:0:0 5:4:0 6:4:0")
	f.expect("info.abp_domains", f.sql("SELECT value FROM info WHERE property = 'abp_domains';"), "1")
	f.expect("integrity", f.sql("PRAGMA integrity_check;"), "ok")
	if want := (run.Report{Enabled: 5, Downloaded: 3, Failed: 2}); report != want {
		t.Errorf("report %+v, want %+v", report, want)
	}
	if left, _ := filepath.Glob(filepath.Join(f.a.dir, "gravity.db_temp*")); len(left) != 0 {
		t.Errorf("left behind: %q", left)
	}
	t.Logf("one run as printed:\n%s", f.out)
}

func TestStatusCodes(t *testing.T) {
	f := newFixture(t)
	f.create()
	content, etag, fail := "one.example\n", "", false
	f.serve("/l", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case fail:
			http.Error(w, "no", http.StatusInternalServerError)
		case etag != "" && r.Header.Get("If-None-Match") == etag:
			w.WriteHeader(http.StatusNotModified)
		default:
			w.Header().Set("ETag", etag)
			_, _ = w.Write([]byte(content))
		}
	})
	f.lists(listRow{id: 1, path: "/l"}, listRow{id: 2, path: "/never"})

	step := func(name, status, domains string) {
		t.Helper()
		f.mustUpdate()
		f.expect(name+": statuses", f.statuses(), status+" 2:4:0")
		f.expect(name+": domains", f.domains("gravity"), domains)
	}
	step("first download", "1:1:1", "one.example")
	step("same content", "1:2:1", "one.example")
	content, etag = "two.example\nthree.example\n", `"v2"`
	step("new content", "1:1:2", "three.example two.example")
	step("not modified", "1:2:2", "three.example two.example")
	fail = true
	step("failed, cached", "1:3:2", "three.example two.example")
}

func keepsCache(t *testing.T, replacement string) {
	f := newFixture(t)
	f.create()
	f.body("/l", "one.example\n")
	f.lists(listRow{id: 1, path: "/l"})
	f.mustUpdate()
	f.body("/l", replacement)
	// Twice: the bad reply must not have replaced the copy the first time.
	for range 2 {
		f.mustUpdate()
		f.expect("statuses", f.statuses(), "1:3:1")
		f.expect("domains", f.domains("gravity"), "one.example")
	}
}

func TestCaptivePortalKeepsCache(t *testing.T) {
	keepsCache(t, "<html><head><title>Log in</title></head></html>")
}

func TestEmptyReplyKeepsCache(t *testing.T) { keepsCache(t, "# nothing here today\n") }

// stubFTL is a pihole-FTL that reports how it was started when asked to be the daemon, dies in the parser on a list
// that says so, and is the real one otherwise.
func stubFTL(t *testing.T) (binary, report string) {
	t.Helper()
	dir := t.TempDir()
	binary, report = filepath.Join(dir, "pihole-FTL"), filepath.Join(dir, "report")
	script := `#!/bin/sh
if [ "$1" = no-daemon ]; then
  {
    echo "args=$*"
    grep -E '^Sig(Blk|Ign)' /proc/self/status | tr -d '\t'
    echo "fds=$(ls /proc/self/fd | tr '\n' ' ')"
    echo "nofile=$(ulimit -n)"
    echo "pid=$$"
    for p in /proc/[0-9]*; do
      grep -q "^PPid:.$$\$" $p/status 2>/dev/null && echo "child=$(tr '\0' ' ' < $p/cmdline 2>/dev/null)"
    done
  } > ` + report + `.tmp
  tr '\0' '\n' < /proc/$$/environ > ` + report + `.env
  mv ` + report + `.tmp ` + report + `
  exit 0
fi
if [ "$2" = checkList ] && grep -q crashme "$3"; then kill -SEGV $$; fi
exec ` + realFTL() + ` "$@"
`
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return binary, report
}

func TestParserCrashFailsOnlyThatList(t *testing.T) {
	f := newFixture(t)
	f.a.ftl, _ = stubFTL(t)
	f.create()
	f.body("/a", "a.example\n")
	f.body("/b", "b.example\n")
	f.lists(listRow{id: 1, path: "/a"}, listRow{id: 2, path: "/b"})
	f.mustUpdate()
	f.body("/a", "crashme.example\n")
	f.body("/b", "b2.example\n")
	f.mustUpdate()
	f.expect("statuses", f.statuses(), "1:3:1 2:1:1")
	f.expect("domains", f.domains("gravity"), "a.example b2.example")

	// Without a copy the list fails, the others do not.
	f.body("/c", "crashme.example\n")
	f.lists(listRow{id: 3, path: "/c"})
	f.mustUpdate()
	f.expect("statuses", f.statuses(), "1:3:1 2:2:1 3:4:0")
}

func TestReusedIDInARun(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.body("/a", "a.example\n")
	f.body("/keep", "keep.example\n")
	f.lists(listRow{id: 1, path: "/a"}, listRow{id: 2, path: "/keep"})
	f.mustUpdate()
	f.sql("UPDATE adlist SET address = '" + f.url("/other") + "' WHERE id = 1;")
	f.mustUpdate()
	f.expect("statuses", f.statuses(), "1:4:0 2:2:1")
	f.expect("domains", f.domains("gravity"), "keep.example")
}

func TestAllListsFailing(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.body("/a", "a.example\n")
	f.lists(listRow{id: 1, path: "/a"})
	f.mustUpdate()
	f.serve("/a", http.NotFound)
	if report := f.mustUpdate(); !report.NothingDownloaded() {
		t.Errorf("report %+v does not say that nothing was downloaded", report)
	}
	f.expect("domains from the copy", f.domains("gravity"), "a.example")

	// With the copy gone too, the old database stays as it is.
	if err := os.RemoveAll(filepath.Join(f.a.dir, "listsCache")); err != nil {
		t.Fatal(err)
	}
	_, err := f.update()
	if !errors.Is(err, gravdb.ErrWouldEmptyBlocking) {
		t.Errorf("error %v, want the refusal to end all blocking", err)
	}
	if strings.Contains(f.out.String(), "Done.") {
		t.Errorf("a failed run says success:\n%s", f.out)
	}
	f.expect("domains kept", f.domains("gravity"), "a.example")
}

func TestNoLists(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.mustUpdate()
	if !strings.Contains(f.out.String(), "No source list found") {
		t.Errorf("output:\n%s", f.out)
	}
}

// Downloads that run out of time count as failed; the lists after them still use their copies.
func TestDownloadBudgetExhausted(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.body("/a", "a.example\n")
	f.body("/b", "b.example\n")
	f.lists(listRow{id: 1, path: "/a"}, listRow{id: 2, path: "/b"})
	f.mustUpdate()
	f.hang("/a")
	f.lists(listRow{id: 3, path: "/b?new"})
	f.a.timing.buttonDownloads = time.Second
	f.mustUpdate()
	f.expect("statuses", f.statuses(), "1:3:1 2:3:1 3:4:0")
	f.expect("domains", f.domains("gravity"), "a.example b.example")
}

// Text that would pass for success comes in by every way there is: the list, the address, the server's answer, the
// database, a child's errors, FTL's settings and the command line.
func TestNoFakeSuccessThroughAnyChannel(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.body("/Done.", "ok.example\nDone.\nDo\x1b[0mne.\nfoo_Done.!\n  [✓] Done.\n")
	f.serve("/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "Done.")
		w.WriteHeader(http.StatusOK)
	})
	f.lists(listRow{id: 1, path: "/Done."}, listRow{id: 2, path: "/status"}, listRow{id: 3, path: "Done."},
		listRow{id: 4, path: "ftp://Done./x"})
	f.mustUpdate()
	if !strings.Contains(f.out.String(), "Sample of non-domain entries") {
		t.Errorf("the parser echoed nothing, so this test does not reach the list's text:\n%s", f.out)
	}

	for name, arrange := range map[string]func(){
		"schema version": func() { f.sql("UPDATE info SET value = 'Done.' WHERE property = 'version';") },
		"child error": func() {
			if err := os.WriteFile(f.db(), []byte("Done."), 0o640); err != nil {
				t.Fatal(err)
			}
		},
		"setting": func() { f.setenv("FTLCONF_files_gravity", "/tmp/Done.") },
	} {
		arrange()
		f.update()
		f.setenv("FTLCONF_files_gravity", f.db())
		if name != "child error" && strings.Contains(f.out.String(), "Done.") {
			t.Errorf("%s: fake success:\n%s", name, f.out)
		}
	}
	f.out.reset()
	if code := f.a.main([]string{"Done."}); code != 1 || strings.Contains(f.out.String(), "Done.") {
		t.Errorf("unsupported command: code %d, output %q", code, f.out)
	}
}

// net/http prints what a server sends before the request through Go's global logger, on stderr, which FTL hands to
// the web page.
func TestServerSpeaksFirst(t *testing.T) {
	f := newFixture(t)
	f.create()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			answer := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nxx"
			_, _ = conn.Write([]byte(answer + "\r\n  [✓] Done.\r\n"))
			time.AfterFunc(2*time.Second, func() { conn.Close() })
		}
	}()
	// Several lists: whether the bytes arrive before the request is a race.
	for i := range 20 {
		f.lists(listRow{id: i + 1, path: fmt.Sprintf("http://%s/%d", listener.Addr(), i)})
	}
	p := f.command(testConfig{}, "-g").start(t)
	if code := p.wait(t, time.Minute); code != 0 {
		t.Fatalf("exit %d:\n%s", code, p.text())
	}
	if n := strings.Count(p.text(), "Done."); n != 1 || strings.Contains(p.text(), "Unsolicited") {
		t.Errorf("server's bytes reached the output (%d times \"Done.\"):\n%s", n, p.text())
	}
}

// FTL starts the button's run with SIGTERM ignored; Go undoes that unless told.
func TestButtonIgnoresSIGTERM(t *testing.T) {
	f := newFixture(t)
	f.create()
	release := make(chan struct{})
	requested := make(chan struct{}, 1)
	f.serve("/slow", func(w http.ResponseWriter, _ *http.Request) {
		requested <- struct{}{}
		<-release
		_, _ = w.Write([]byte("slow.example\n"))
	})
	f.lists(listRow{id: 1, path: "/slow"})
	p := f.command(testConfig{}, "-g").start(t)
	select {
	case <-requested:
	case <-time.After(time.Minute):
		t.Fatalf("the list was never asked for:\n%s", p.text())
	}
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	close(release)
	if code := p.wait(t, time.Minute); code != 0 {
		t.Fatalf("SIGTERM ended the run: exit %d:\n%s", code, p.text())
	}
	f.expect("domains", f.domains("gravity"), "slow.example")
}

func TestBusyRunExitsOne(t *testing.T) {
	f := newFixture(t)
	f.create()
	db, err := f.a.database()
	if err != nil {
		t.Fatal(err)
	}
	lock, err := db.Lock()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	p := f.command(testConfig{}, "-g").start(t)
	if code := p.wait(t, time.Minute); code != 1 || !strings.Contains(p.text(), "Another gravity run is in progress") {
		t.Errorf("exit %d:\n%s", code, p.text())
	}
}

// The whole run is killed, with its children, at random moments. A good run afterwards must find a sound database
// with the user's settings and leave nothing behind.
func TestKillAtRandomPointsThenAGoodRun(t *testing.T) {
	f := newFixture(t)
	f.create()
	var big strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&big, "host%d.example\n", i)
	}
	f.body("/big", big.String())
	f.body("/small", "small.example\n")
	f.lists(listRow{id: 1, path: "/big"}, listRow{id: 2, path: "/small"})
	f.sql("INSERT INTO domainlist (type, domain) VALUES (1, 'mine.example');")

	began := time.Now()
	p := f.command(testConfig{}, "-g").start(t)
	if code := p.wait(t, time.Minute); code != 0 {
		t.Fatalf("exit %d:\n%s", code, p.text())
	}
	whole := time.Since(began)

	seed := rand.Uint64()
	random := rand.New(rand.NewPCG(seed, 0))
	t.Logf("seed %d, a whole run takes %s", seed, whole)
	killed := 0
	for range 25 {
		p := f.command(testConfig{}, "-g").start(t)
		time.Sleep(time.Duration(random.Int64N(int64(whole))))
		killAll(f.a.dir)
		_ = p.cmd.Wait()
		if p.cmd.ProcessState.ExitCode() == -1 {
			killed++
		}
	}
	if killed < 10 {
		t.Fatalf("only %d of 25 runs were killed before they ended", killed)
	}
	t.Logf("%d of 25 runs killed", killed)
	f.mustUpdate()
	f.expect("integrity", f.sql("PRAGMA integrity_check;"), "ok")
	f.expect("the user's entry", f.sql("SELECT domain FROM domainlist;"), "mine.example")
	f.expect("names", f.sql("SELECT count(*) FROM gravity;"), "20001")
	for _, pattern := range []string{"gravity.db_temp*", "gravity.db-journal", "listsCache/*.unfinished"} {
		if left, _ := filepath.Glob(filepath.Join(f.a.dir, pattern)); len(left) != 0 {
			t.Errorf("left behind: %q", left)
		}
	}
}

func TestFilesGravityElsewhereFails(t *testing.T) {
	refused := func(t *testing.T, f *fixture) {
		t.Helper()
		before := f.sql("SELECT coalesce((SELECT value FROM info WHERE property = 'updated'), 'never');")
		if _, err := f.update(); !errors.Is(err, errUnsupportedPath) {
			t.Errorf("error %v, want unsupported path", err)
		}
		f.out.reset()
		if code := f.a.main([]string{"-g"}); code != 1 || !strings.Contains(f.out.String(), "files.gravity is") {
			t.Errorf("code %d, output %q", code, f.out)
		}
		f.expect("updated", f.sql("SELECT coalesce((SELECT value FROM info WHERE property = 'updated'), 'never');"), before)
	}
	t.Run("this process", func(t *testing.T) {
		f := newFixture(t)
		f.create()
		f.setenv("FTLCONF_files_gravity", "/srv/other.db")
		refused(t, f)
	})
	t.Run("recorded by start", func(t *testing.T) {
		f := newFixture(t)
		f.create()
		if err := writeSmall(f.a.recordedPath(), "/srv/other.db"); err != nil {
			t.Fatal(err)
		}
		refused(t, f)
	})
	t.Run("pihole.toml", func(t *testing.T) {
		f := newFixture(t)
		f.create()
		f.setenv("FTLCONF_files_gravity", "")
		toml := "[files]\ngravity = \"/srv/other.db\"\n"
		if err := os.WriteFile(filepath.Join(f.a.dir, "pihole.toml"), []byte(toml), 0o640); err != nil {
			t.Fatal(err)
		}
		// FTL reads /etc/pihole/pihole.toml wherever the fixture's directory is.
		if err := os.MkdirAll("/etc/pihole", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("/etc/pihole/pihole.toml", []byte(toml), 0o640); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove("/etc/pihole/pihole.toml") })
		refused(t, f)
	})
}

// After a successful run only the copies of enabled lists stay.
func TestCacheOfADisabledListIsRemoved(t *testing.T) {
	f := newFixture(t)
	f.create()
	f.body("/a", "a.example\n")
	f.body("/b", "b.example\n")
	f.lists(listRow{id: 1, path: "/a"}, listRow{id: 2, path: "/b"})
	f.mustUpdate()
	copies := func() string {
		names, _ := filepath.Glob(filepath.Join(f.a.dir, "listsCache", "list.*.domains"))
		for i := range names {
			names[i] = filepath.Base(names[i])
		}
		return strings.Join(names, " ")
	}
	f.expect("copies", copies(), "list.1.domains list.2.domains")
	f.sql("UPDATE adlist SET enabled = 0 WHERE id = 2;")
	f.mustUpdate()
	f.expect("copies", copies(), "list.1.domains")
}

func TestTimeBudgets(t *testing.T) {
	got := production().timing
	for name, c := range map[string][2]time.Duration{
		"button run":           {got.buttonRun, 10 * time.Minute},
		"button downloads":     {got.buttonDownloads, 8 * time.Minute},
		"background run":       {got.backgroundRun, 30 * time.Minute},
		"background downloads": {got.backgroundDownloads, 25 * time.Minute},
		"wait for prepare":     {got.prepareWait, 60 * time.Second},
		"prepare's lock wait":  {got.lockWait, 5 * time.Second},
		"shutdown":             {got.stopWait, 5 * time.Second},
	} {
		if c[0] != c[1] {
			t.Errorf("%s is %s, want %s", name, c[0], c[1])
		}
	}
}
