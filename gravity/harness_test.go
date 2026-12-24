package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/fetch"
	"github.com/D10Scot/pihole-hardened/gravity/internal/run"
)

// appConfig makes this test binary act as the program itself: start runs it again as prepare and first-run.
const appConfig = "PIHOLE_TEST_APP"

type testConfig struct {
	Dir, FTL, Self, StateDir string
	PrepareWait, LockWait    time.Duration
	PanicInStart             bool
	PanicInPrepare           bool
	PanicInScheduler         bool
	// Root leaves the program to ask who it is: the tests of the image build run as root, which it refuses.
	Root bool
	// Complain has prepare write to stderr, as a crash of it would.
	Complain   bool
	ButtonList time.Duration
	Check      time.Duration
}

// anyUser stands for the image's user.
func anyUser() int { return 65532 }

func TestMain(m *testing.M) {
	if encoded := os.Getenv(appConfig); encoded != "" {
		os.Exit(actAsProgram(encoded))
	}
	if os.Getenv("PIHOLE_FTL") == "" {
		fmt.Fprintln(os.Stderr, "FAIL: PIHOLE_FTL is not set; it must name the built pihole-FTL")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

type panicClock struct{ systemClock }

func (panicClock) After(time.Duration) <-chan time.Time { panic("clock broke on purpose") }

type panicFS struct{}

func (panicFS) Open(string) (fs.File, error) { panic("scripts broke on purpose") }

func actAsProgram(encoded string) int {
	var c testConfig
	if err := json.Unmarshal([]byte(encoded), &c); err != nil {
		panic(err)
	}
	a := production()
	a.dir, a.ftl, a.self, a.stateDir, a.policy = c.Dir, c.FTL, c.Self, c.StateDir, loopbackOnly
	if c.PrepareWait != 0 {
		a.timing.prepareWait = c.PrepareWait
	}
	if c.LockWait != 0 {
		a.timing.lockWait = c.LockWait
	}
	if c.Check != 0 {
		a.timing.check = c.Check
	}
	if c.ButtonList != 0 {
		a.timing.buttonList = c.ButtonList
	}
	if !c.Root {
		a.uid = anyUser
	}
	args := os.Args[1:]
	if c.PanicInScheduler && args[0] == "scheduler" {
		a.sql = panicFS{}
	}
	if c.Complain && args[0] == "prepare" {
		fmt.Fprintln(os.Stderr, "a complaint on stderr")
	}
	if c.PanicInStart && args[0] == "start" {
		a.clock = panicClock{}
	}
	if c.PanicInPrepare && args[0] == "prepare" {
		a.sql = panicFS{}
	}
	return a.main(args)
}

// loopbackOnly stands in for the production policy, which refuses the test's list server.
func loopbackOnly(a netip.Addr) fetch.Class {
	if a.IsLoopback() {
		return fetch.Public
	}
	return fetch.Refused
}

func realFTL() string { return os.Getenv("PIHOLE_FTL") }

// recorder keeps every write apart, to check how the last line is written.
type recorder struct {
	mu     sync.Mutex
	writes []string
}

func (r *recorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes = append(r.writes, string(p))
	return len(p), nil
}

func (r *recorder) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.writes, "")
}

func (r *recorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes = nil
}

// fixture is one database directory with the program pointed at it, and a list server on loopback.
type fixture struct {
	t      *testing.T
	a      *app
	out    *recorder
	server *httptest.Server

	mu    sync.Mutex
	pages map[string]http.HandlerFunc
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, out: &recorder{}, pages: map[string]http.HandlerFunc{}}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		page := f.pages[r.URL.Path]
		f.mu.Unlock()
		if page == nil {
			http.NotFound(w, r)
			return
		}
		page(w, r)
	}))
	t.Cleanup(f.server.Close)
	a := production()
	a.dir, a.stateDir, a.ftl, a.policy = t.TempDir(), t.TempDir(), realFTL(), loopbackOnly
	a.stdout, a.out, a.uid = f.out, run.NewPrinter(f.out), anyUser
	a.environ = []string{} // not the test runner's
	f.a = a
	f.setenv("PIHOLE_GRAVITY_ALLOW_HTTP_HOSTS", "127.0.0.1")
	// FTL names /etc/pihole whatever directory a test uses.
	f.setenv("FTLCONF_files_gravity", a.gravityDB())
	// Processes a test leaves behind hold the lock and the pipes.
	t.Cleanup(func() { killAll(a.dir) })
	return f
}

// setenv sets a variable of the program, or removes it if value is "".
func (f *fixture) setenv(name, value string) {
	f.a.environ = slices.DeleteFunc(slices.Clone(f.a.environ), func(kv string) bool { return strings.HasPrefix(kv, name+"=") })
	if value != "" {
		f.a.environ = append(f.a.environ, name+"="+value)
	}
}

func (f *fixture) serve(path string, page http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pages[path] = page
}

func (f *fixture) body(path, content string) {
	f.serve(path, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(content)) })
}

// hang answers nothing until the client leaves.
func (f *fixture) hang(path string) {
	f.serve(path, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
}

func (f *fixture) url(path string) string { return f.server.URL + path }

func (f *fixture) db() string { return f.a.gravityDB() }

func (f *fixture) sql(query string) string {
	f.t.Helper()
	cmd := exec.Command(realFTL(), "sqlite3", "-ni", f.db())
	cmd.Stdin = strings.NewReader(".timeout 10000\n" + query + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		f.t.Fatalf("SQL %q: %v: %s", query, err, out)
	}
	return strings.TrimSpace(string(out))
}

// create makes the database, without the default list and without going to the network.
func (f *fixture) create() {
	f.t.Helper()
	if code := f.a.prepare(); code != 0 {
		f.t.Fatalf("prepare failed:\n%s", f.out)
	}
	f.sql("DELETE FROM adlist;")
	f.out.reset()
}

type listRow struct {
	id, kind int
	path     string
	disabled bool
}

func (f *fixture) lists(rows ...listRow) {
	f.t.Helper()
	for _, r := range rows {
		address := r.path
		if strings.HasPrefix(address, "/") {
			address = f.url(address)
		}
		enabled := 1
		if r.disabled {
			enabled = 0
		}
		f.sql(fmt.Sprintf("INSERT INTO adlist (id, address, type, enabled) VALUES (%d, '%s', %d, %d);",
			r.id, strings.ReplaceAll(address, "'", "''"), r.kind, enabled))
	}
}

// update is what the button does, without the signal handling.
func (f *fixture) update() (run.Report, error) {
	f.out.reset()
	return f.a.update(context.Background(), updateOptions{
		run: f.a.timing.buttonRun, downloads: f.a.timing.buttonDownloads,
	})
}

func (f *fixture) mustUpdate() run.Report {
	f.t.Helper()
	report, err := f.update()
	if err != nil {
		f.t.Fatalf("update failed: %v\n%s", err, f.out)
	}
	f.success()
	return report
}

// success checks that the success line is there once, last and written alone.
func (f *fixture) success() {
	f.t.Helper()
	all := f.out.String()
	if n := strings.Count(all, "Done."); n != 1 {
		f.t.Errorf("fake success: %d times \"Done.\", want 1:\n%s", n, all)
	}
	if last := f.out.writes[len(f.out.writes)-1]; last != "  [✓] Done.\n" {
		f.t.Errorf("the last write is %q, not the success line alone", last)
	}
}

func (f *fixture) domains(table string) string {
	return f.sql("SELECT group_concat(domain, ' ') FROM (SELECT DISTINCT domain FROM " + table + " ORDER BY domain);")
}

func (f *fixture) statuses() string {
	return f.sql("SELECT group_concat(id || ':' || status || ':' || number, ' ') FROM (SELECT * FROM adlist ORDER BY id);")
}

func (f *fixture) expect(what, got, want string) {
	f.t.Helper()
	if got != want {
		f.t.Errorf("%s is %q, want %q\noutput:\n%s", what, got, want, f.out)
	}
}

func newPrinter(w io.Writer) *run.Printer { return run.NewPrinter(w) }

// hangAfter answers nothing until the client leaves, and says that it was asked.
func hangAfter(requested chan<- struct{}) http.HandlerFunc {
	return func(_ http.ResponseWriter, r *http.Request) {
		select {
		case requested <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}
}

// --- the program as its own process -------------------------------------------------------------

type process struct {
	cmd    *exec.Cmd
	output string // file that stdout and stderr go to
}

// command is the program as a process of its own, with the fixture's settings.
func (f *fixture) command(c testConfig, args ...string) *process {
	f.t.Helper()
	self, err := os.Executable()
	if err != nil {
		f.t.Fatal(err)
	}
	c.Dir, c.StateDir = f.a.dir, f.a.stateDir
	if c.FTL == "" {
		c.FTL = f.a.ftl
	}
	if c.Self == "" {
		c.Self = self
	}
	encoded, err := json.Marshal(c)
	if err != nil {
		f.t.Fatal(err)
	}
	p := &process{cmd: exec.Command(self, args...), output: filepath.Join(f.t.TempDir(), "output")}
	file, err := os.Create(p.output)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { file.Close() })
	p.cmd.Stdout, p.cmd.Stderr = file, file
	p.cmd.Env = append([]string{appConfig + "=" + string(encoded)}, f.a.environ...)
	return p
}

func (p *process) start(t *testing.T) *process {
	t.Helper()
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return p
}

// wait returns the exit status, and fails the test if the process does not end in time.
func (p *process) wait(t *testing.T, limit time.Duration) int {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case <-done:
		return p.cmd.ProcessState.ExitCode()
	case <-time.After(limit):
		_ = p.cmd.Process.Kill()
		<-done
		t.Fatalf("still running after %s:\n%s", limit, p.text())
		return -1
	}
}

func (p *process) text() string {
	b, _ := os.ReadFile(p.output)
	return string(b)
}

func until(t *testing.T, what string, limit time.Duration, condition func() bool) {
	t.Helper()
	for end := time.Now().Add(limit); !condition(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("gave up waiting for %s", what)
		}
	}
}

// processes is every process that names dir in its arguments or environment, except this one.
func processes(dir string) []int {
	var found []int
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		cmdline, _ := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		environ, _ := os.ReadFile("/proc/" + e.Name() + "/environ")
		if bytes.Contains(cmdline, []byte(dir)) || bytes.Contains(environ, []byte(dir)) {
			found = append(found, pid)
		}
	}
	return found
}

func killAll(dir string) {
	for range 50 {
		pids := processes(dir)
		if len(pids) == 0 {
			return
		}
		for _, pid := range pids {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
