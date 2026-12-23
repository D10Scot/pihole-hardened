package run

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/cache"
	"github.com/D10Scot/pihole-hardened/gravity/internal/fetch"
	"github.com/D10Scot/pihole-hardened/gravity/internal/ftl"
	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
)

// world stands for the database, the cache and the network, and writes down what a run does to them.
type world struct {
	t     *testing.T
	calls []string
	dir   string

	busy    bool
	space   func(n int) error
	spaced  int
	set     gravdb.ListSet
	restore *gravdb.Restore
	skipped []gravdb.SkippedBackup
	moves   string // where Swap says it moved the first skipped backup
	fresh   bool
	// budget, if set, is a size limit shared by all lists, and used what the parsed ones took of it.
	budget, used int64
	numbers      map[int32]int
	stored       map[int64]int
	// slow is a content whose check does not end before its context does.
	slow string
	// Errors by step name: "build", "lists", "finish", "swap", "parse 1", "failed 1", "store 1", "newtemp 1".
	errs map[string]error
	// bodies and fetchErrs are by address; cached holds the copies by list id.
	bodies    map[string]string
	fetchErrs map[string]error
	results   map[string]fetch.Result
	cached    map[int64]cache.Entry
	// check decides about a file's content. Nil counts its lines.
	check    func(content string) (gravdb.Counts, error)
	onFetch  func(ctx context.Context, address string) error
	warnings []error
	out      bytes.Buffer
	writes   []string
}

func newWorld(t *testing.T, addresses ...string) *world {
	w := &world{t: t, dir: t.TempDir(), errs: map[string]error{}, bodies: map[string]string{},
		fetchErrs: map[string]error{}, results: map[string]fetch.Result{}, cached: map[int64]cache.Entry{}, stored: map[int64]int{}}
	for i, a := range addresses {
		w.set.Lists = append(w.set.Lists, gravdb.List{ID: int32(i + 1), Address: a})
		w.bodies[a] = fmt.Sprintf("new%d.example\n", i+1)
	}
	return w
}

func (w *world) Write(p []byte) (int, error) {
	w.writes = append(w.writes, string(p))
	return w.out.Write(p)
}

func (w *world) did(format string, args ...any) error {
	call := fmt.Sprintf(format, args...)
	w.calls = append(w.calls, call)
	return w.errs[call]
}

type nopLock struct{ w *world }

func (l nopLock) Close() error { return l.w.did("unlock") }

func (w *world) Lock() (Lock, error) {
	if w.busy {
		return nil, gravdb.ErrBusy
	}
	return nopLock{w}, w.did("lock")
}
func (w *world) Create(context.Context, Lock) (bool, error)     { return false, w.did("create") }
func (w *world) Recover(context.Context, Lock) (Rebuild, error) { return w, w.did("recover") }
func (w *world) CheckSpace(uint64) error {
	w.spaced++
	if w.space != nil {
		return w.space(w.spaced)
	}
	return nil
}
func (w *world) Numbers(context.Context) (map[int32]int, error) { return w.numbers, nil }
func (w *world) Skipped() []gravdb.SkippedBackup                { return w.skipped }
func (w *world) Recreated() bool                                { return w.fresh }
func (w *world) Build(context.Context) error                    { return w.did("build") }
func (w *world) Restored() *gravdb.Restore                      { return w.restore }
func (w *world) Finish(context.Context) error                   { return w.did("finish") }
func (w *world) Discard(context.Context) error                  { return w.did("discard") }
func (w *world) Lists(context.Context) (gravdb.ListSet, error) {
	return w.set, w.did("lists")
}
func (w *world) Totals(context.Context) (gravdb.Totals, error) {
	return gravdb.Totals{Blocked: 7, Allowed: 2}, w.did("totals")
}
func (w *world) Swap(context.Context) (gravdb.SwapResult, error) {
	// As a restore does: the file is moved, and so named, only here.
	if w.moves != "" {
		w.skipped[0].Kept = w.moves
	}
	return gravdb.SwapResult{Held: 12 * time.Millisecond, Warnings: w.warnings}, w.did("swap")
}
func (w *world) CheckList(ctx context.Context, l gravdb.List, file string, reserved int64) (gravdb.Counts, error) {
	content, err := os.ReadFile(file)
	if err != nil {
		w.t.Fatal(err)
	}
	_ = w.did("check %d %q", l.ID, content)
	if w.budget > 0 {
		names := strings.Count(string(content), ".example")
		if w.used+gravdb.Estimate(int64(len(content)), names)+reserved > w.budget {
			return gravdb.Counts{}, gravdb.ErrDatabaseTooLarge
		}
	}
	if w.slow != "" && string(content) == w.slow {
		select {
		case <-ctx.Done():
			return gravdb.Counts{}, parserDied()
		case <-time.After(5 * time.Second):
		}
	}
	if w.check != nil {
		return w.check(string(content))
	}
	return gravdb.Counts{Exact: strings.Count(string(content), ".example")}, nil
}
func (w *world) Parse(_ context.Context, l gravdb.List, file string, s gravdb.Status, private bool) (string, error) {
	content, err := os.ReadFile(file)
	if err != nil {
		w.t.Fatal(err)
	}
	_ = w.did("parse %d status=%d private=%v %q", l.ID, s, private, content)
	w.used += gravdb.Estimate(int64(len(content)), strings.Count(string(content), ".example"))
	return "  [✓] Parsed by the fake", w.errs[fmt.Sprintf("parse %d", l.ID)]
}
func (w *world) Failed(_ context.Context, l gravdb.List) error { return w.did("failed %d", l.ID) }

func (w *world) Load(id int64, _ string) (cache.Entry, error) {
	e, ok := w.cached[id]
	if !ok {
		return cache.Entry{}, cache.ErrNoCopy
	}
	return e, nil
}
func (w *world) NewTemp(id int64) (*os.File, error) {
	if err := w.errs[fmt.Sprintf("newtemp %d", id)]; err != nil {
		return nil, err
	}
	return os.CreateTemp(w.dir, "temp")
}
func (w *world) Store(id int64, _, _, _, _ string, names int) error {
	_ = w.did("store %d", id)
	w.stored[id] = names
	return w.errs[fmt.Sprintf("store %d", id)]
}
func (w *world) Prune(enabled map[int64]string) error { return w.did("prune %v", enabled) }
func (w *world) RemoveUnfinished() error              { return w.did("remove-unfinished") }

func (w *world) Fetch(ctx context.Context, address string, _ fetch.Validators, dst io.Writer, _ func() error) (fetch.Result, error) {
	_ = w.did("fetch %s", address)
	if w.onFetch != nil {
		if err := w.onFetch(ctx, address); err != nil {
			return fetch.Result{}, err
		}
	}
	if err := w.fetchErrs[address]; err != nil {
		return fetch.Result{}, err
	}
	if res, ok := w.results[address]; ok && res.Status == fetch.NotModified {
		return res, nil
	}
	_, err := io.WriteString(dst, w.bodies[address])
	res := w.results[address]
	res.Status = fetch.Modified
	if res.SHA256 == "" {
		res.SHA256 = "new"
	}
	return res, err
}

// copyOf gives list id a cached copy.
func (w *world) copyOf(id int64, content, hash string) {
	path := fmt.Sprintf("%s/copy%d", w.dir, id)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		w.t.Fatal(err)
	}
	w.cached[id] = cache.Entry{Path: path, SHA256: hash}
}

func (w *world) config() Config {
	return Config{DB: w, OpenCache: func() (Cache, error) { return w, nil }, Fetcher: w, Out: NewPrinter(w)}
}

func (w *world) update() (Report, error) { return Update(context.Background(), w.config()) }

func (w *world) matching(prefix string) []string {
	var out []string
	for _, c := range w.calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

func (w *world) index(call string) int {
	i := slices.IndexFunc(w.calls, func(c string) bool { return strings.HasPrefix(c, call) })
	if i < 0 {
		w.t.Fatalf("%q was never called; calls:\n%s", call, strings.Join(w.calls, "\n"))
	}
	return i
}

func (w *world) order(calls ...string) {
	w.t.Helper()
	for i := 1; i < len(calls); i++ {
		if w.index(calls[i-1]) >= w.index(calls[i]) {
			w.t.Errorf("%q did not come before %q; calls:\n%s", calls[i-1], calls[i], strings.Join(w.calls, "\n"))
		}
	}
}

func TestOrderOfARun(t *testing.T) {
	w := newWorld(t, "https://a.example/1")
	if _, err := w.update(); err != nil {
		t.Fatal(err)
	}
	w.order("lock", "create", "recover", "remove-unfinished", "build", "lists", "fetch", "check 1", "parse 1",
		"store 1", "finish", "totals", "swap", "prune", "discard", "unlock")
}

// Every list ends in Parse or in Failed: a row left alone would keep the status and counts of the run before.
func TestEveryListEndsInParseOrFailed(t *testing.T) {
	w := newWorld(t, "a:ok", "b:fetch-fails", "c:check-fails", "d:fetch-fails-cached", "e:check-fails-cached")
	w.fetchErrs["b:fetch-fails"] = errors.New("no")
	w.fetchErrs["d:fetch-fails-cached"] = errors.New("no")
	w.bodies["c:check-fails"] = "crash"
	w.bodies["e:check-fails-cached"] = "crash"
	w.copyOf(4, "old4.example\n", "h4")
	w.copyOf(5, "old5.example\n", "h5")
	w.check = func(content string) (gravdb.Counts, error) {
		if content == "crash" {
			return gravdb.Counts{}, errors.New("parser died")
		}
		return gravdb.Counts{Exact: 1}, nil
	}
	report, err := w.update()
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[int]string{
		1: `parse 1 status=1 private=false "new1.example\n"`,
		2: "failed 2", 3: "failed 3",
		4: `parse 4 status=3 private=true "old4.example\n"`,
		5: `parse 5 status=3 private=true "old5.example\n"`,
	} {
		got := append(w.matching(fmt.Sprintf("parse %d", id)), w.matching(fmt.Sprintf("failed %d", id))...)
		if len(got) != 1 || got[0] != want {
			t.Errorf("list %d ended in %q, want %q", id, got, want)
		}
	}
	if stores := w.matching("store"); !slices.Equal(stores, []string{"store 1"}) {
		t.Errorf("stored %q, want only the list that was parsed from a new download", stores)
	}
	if want := (Report{Enabled: 5, Downloaded: 1, Cached: 2, Failed: 2}); report != want {
		t.Errorf("report %+v, want %+v", report, want)
	}
}

// parserDied is CheckList's error when the parser was killed.
func parserDied() error {
	return fmt.Errorf("checking the list: %w", &ftl.ExitError{Code: -1, State: "signal: segmentation fault"})
}

// A cached copy passed the parser when it was stored. One failure is tried again; a second removes the copy and ends
// the run with the old database kept, on every path that uses a copy. A stop of the run removes nothing.
func TestCachedCopyIsCheckedTwice(t *testing.T) {
	paths := map[string]func(*world){
		"failed download": func(w *world) { w.fetchErrs["a:1"] = errors.New("no") },
		"unchanged":       func(w *world) { w.results["a:1"] = fetch.Result{Status: fetch.NotModified} },
		"empty reply":     func(w *world) { w.bodies["a:1"] = "# nothing\n" },
	}
	for name, arrange := range paths {
		for _, failures := range []int{1, 2} {
			w := newWorld(t, "a:1")
			w.copyOf(1, "old.example\n", "h")
			arrange(w)
			left := failures
			w.check = func(content string) (gravdb.Counts, error) {
				if content == "old.example\n" && left > 0 {
					left--
					return gravdb.Counts{}, parserDied()
				}
				return gravdb.Counts{Exact: strings.Count(content, ".example")}, nil
			}
			_, err := w.update()
			_, statErr := os.Stat(w.cached[1].Path)
			switch {
			case failures == 1:
				if err != nil || statErr != nil {
					t.Errorf("%s, one failure: run %v, copy %v\n%s", name, err, statErr, w.out.String())
				}
				w.index("swap")
			default:
				if err == nil || !os.IsNotExist(statErr) {
					t.Errorf("%s, two failures: run %v, copy %v\n%s", name, err, statErr, w.out.String())
				}
				if got := slices.Concat(w.matching("swap"), w.matching("failed")); len(got) != 0 {
					t.Errorf("%s, two failures: the list was dropped or the database swapped: %q", name, got)
				}
			}
		}
	}
}

func TestStopDuringACheckKeepsTheCopy(t *testing.T) {
	for _, during := range []int{1, 2} {
		w := newWorld(t, "a:1")
		w.copyOf(1, "old.example\n", "h")
		w.fetchErrs["a:1"] = errors.New("no")
		ctx, cancel := context.WithCancel(context.Background())
		n := 0
		w.check = func(string) (gravdb.Counts, error) {
			if n++; n == during {
				cancel()
			}
			return gravdb.Counts{}, parserDied()
		}
		if _, err := Update(ctx, w.config()); !errors.Is(err, context.Canceled) {
			t.Errorf("check %d: %v", during, err)
		}
		if _, err := os.Stat(w.cached[1].Path); err != nil {
			t.Errorf("stopped during check %d, the copy is gone: %v", during, err)
		}
	}
}

// Each check has its own time, and one that uses it up fails that list, not the run.
func TestSlowCheckFailsOnlyThatList(t *testing.T) {
	w := newWorld(t, "a:slow", "b:2")
	w.slow = "new1.example\n"
	cfg := w.config()
	cfg.CheckLimit = 50 * time.Millisecond
	report, err := Update(context.Background(), cfg)
	if err != nil || report.Failed != 1 || report.Downloaded != 1 {
		t.Fatalf("report %+v, %v\n%s", report, err, w.out.String())
	}
	w.index("failed 1")
	w.index("parse 2")
}

// A failure that is not the parser's says nothing about a copy: only that list fails, once, and its copy stays. The
// size and name limits are shared, so otherwise one list that grows would get the copies of those after it deleted.
func TestOtherFailuresKeepTheCopy(t *testing.T) {
	failures := map[string]error{
		"the shared size limit": fmt.Errorf("%w", gravdb.ErrDatabaseTooLarge),
		"the name limit":        fmt.Errorf("%w: 6000000", gravdb.ErrTooManyNames),
		"a read error":          fmt.Errorf("checking the list: %w", &os.PathError{Op: "stat", Err: syscall.EIO}),
		"an unknown error":      errors.New("checking the list: FTL printed no summary"),
		"a timeout":             nil,
	}
	paths := map[string]func(*world){
		"failed download": func(w *world) { w.fetchErrs["b:2"] = errors.New("no") },
		"unchanged":       func(w *world) { w.results["b:2"] = fetch.Result{Status: fetch.NotModified} },
		"empty reply":     func(w *world) { w.bodies["b:2"] = "# nothing\n" },
	}
	for reason, failure := range failures {
		for path, arrange := range paths {
			name := reason + ", " + path
			w := newWorld(t, "a:1", "b:2", "c:3")
			w.copyOf(2, "old.example\n", "h")
			arrange(w)
			cfg := w.config()
			if failure == nil {
				w.slow, cfg.CheckLimit = "old.example\n", 20*time.Millisecond
			} else {
				w.check = func(content string) (gravdb.Counts, error) {
					if content == "old.example\n" {
						return gravdb.Counts{}, failure
					}
					return gravdb.Counts{Exact: strings.Count(content, ".example")}, nil
				}
			}
			report, err := Update(context.Background(), cfg)
			if err != nil {
				t.Errorf("%s: the run was aborted: %v", name, err)
				continue
			}
			if _, err := os.Stat(w.cached[2].Path); err != nil {
				t.Errorf("%s: the copy is gone: %v", name, err)
			}
			if n := len(w.matching(`check 2 "old`)); n != 1 {
				t.Errorf("%s: the copy was checked %d times", name, n)
			}
			w.index("failed 2")
			w.index("parse 3")
			w.index("swap")
			if got := w.matching("store 2"); len(got) != 0 || report.Failed != 1 {
				t.Errorf("%s: stored %q, report %+v", name, got, report)
			}
			if !strings.Contains(w.out.String(), "cannot be used in this run and is kept") {
				t.Errorf("%s: the output does not say so:\n%s", name, w.out.String())
			}
		}
	}
}

// The size limit is shared. A list that grows must lose against the copies of the lists still to come, fall back on
// its own, and leave theirs their room, wherever in the order it is.
func TestGrownListLeavesRoomForTheOthers(t *testing.T) {
	const old, grown = "old.example\n", "a.example\nb.example\nc.example\nd.example\ne.example\n"
	one, big := gravdb.Estimate(int64(len(old)), 1), gravdb.Estimate(int64(len(grown)), 5)
	for _, which := range []int{1, 2, 3} {
		w := newWorld(t, "a:1", "b:2", "c:3")
		for id, address := range []string{"a:1", "b:2", "c:3"} {
			w.copyOf(int64(id+1), old, "h")
			w.bodies[address] = old
		}
		w.bodies[[]string{"a:1", "b:2", "c:3"}[which-1]] = grown
		// Room for the three copies, or for the grown list and one of them.
		w.budget = big + one
		report, err := w.update()
		if err != nil || report.Failed != 0 || report.Cached != 1 || report.Unused != 0 {
			t.Errorf("list %d grew: %+v, %v\n%s", which, report, err, w.out.String())
		}
		for id := 1; id <= 3; id++ {
			w.index(fmt.Sprintf("parse %d ", id))
		}
		w.index(fmt.Sprintf("parse %d status=%d private=true %q", which, gravdb.StatusCached, old))
	}
}

func TestNewHugeListFailsAlone(t *testing.T) {
	const old = "old.example\n"
	w := newWorld(t, "a:huge", "b:2", "c:3")
	for id, address := range []string{"b:2", "c:3"} {
		w.copyOf(int64(id+2), old, "h")
		w.bodies[address] = old
	}
	w.bodies["a:huge"] = strings.Repeat("x.example\n", 100)
	w.budget = 2 * gravdb.Estimate(int64(len(old)), 1)
	report, err := w.update()
	if err != nil || report.Failed != 1 || report.Downloaded != 2 || report.Unused != 0 {
		t.Errorf("%+v, %v\n%s", report, err, w.out.String())
	}
	w.index("failed 1")
	w.index("parse 2 ")
	w.index("parse 3 ")
}

// listed gives list id a copy with a recorded count, or none if names is negative.
func (w *world) listed(id int64, content string, names int) {
	w.copyOf(id, content, "h")
	e := w.cached[id]
	e.Names, e.Counted = max(names, 0), names >= 0
	w.cached[id] = e
}

// Room for a later list goes by what the parser accepted from its copy, not by what else the file holds.
func TestPaddedCopyDoesNotPushOthersOut(t *testing.T) {
	const small = "a.example\n"
	padding := "b.example\n" + strings.Repeat("# rejected words and more words\n<junk> <junk> <junk>\n", 500)
	for name, arrange := range map[string]func(*world){
		"recorded count": func(w *world) { w.listed(2, padding, 1) },
		"old database's number": func(w *world) {
			w.listed(2, padding, -1)
			w.numbers = map[int32]int{2: 1}
		},
	} {
		w := newWorld(t, "a:1", "b:2")
		w.bodies["a:1"] = small
		w.results["b:2"] = fetch.Result{Status: fetch.NotModified}
		arrange(w)
		// What list 1 needs, and the room a single name of list 2 may take.
		// Written out, not asked of Estimate: the most one name of list 2 can cost.
		w.budget = gravdb.Estimate(int64(len(small)), 1) + 2*(261+12)
		report, err := w.update()
		if err != nil || report.Downloaded != 2 || report.Cached != 0 {
			t.Errorf("%s: %+v, %v\n%s", name, report, err, w.out.String())
		}
	}
}

// Whatever is reserved, and however wrongly, it costs no list its own good copy.
func TestReservationNeverDropsACopy(t *testing.T) {
	const old = "old.example\n"
	paths := map[string]func(*world, string){
		"unchanged":       func(w *world, a string) { w.results[a] = fetch.Result{Status: fetch.NotModified} },
		"failed download": func(w *world, a string) { w.fetchErrs[a] = errors.New("no") },
		"too large reply": func(w *world, a string) { w.bodies[a] = strings.Repeat("x.example\n", 100) },
	}
	for name, arrange := range paths {
		w := newWorld(t, "a:1", "b:2", "c:3")
		for id, address := range []string{"a:1", "b:2", "c:3"} {
			// An absurd record: each copy claims the most names there can be.
			w.listed(int64(id+1), old, math.MaxInt)
			arrange(w, address)
		}
		w.budget = 3 * gravdb.Estimate(int64(len(old)), 1)
		report, err := w.update()
		if err != nil || report.Failed != 0 || report.Unused != 0 {
			t.Errorf("%s: %+v, %v\n%s", name, report, err, w.out.String())
		}
		for id := 1; id <= 3; id++ {
			w.index(fmt.Sprintf("parse %d ", id))
		}
	}
}

// For any lists that fitted in the run before, whatever one of them brings now, no other loses its domains: every list
// is still parsed, with what it brought or from its copy.
func TestNoListCostsAnotherItsDomains(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	list := func(names int) string {
		var b strings.Builder
		for i := range names {
			fmt.Fprintf(&b, "0.0.0.0 %s%d.example\n", strings.Repeat("x", random.IntN(200)), i)
		}
		if random.IntN(2) == 0 {
			b.WriteString("# " + strings.Repeat("comment ", random.IntN(2000)) + "\n")
		}
		if random.IntN(3) == 0 {
			// Rejected words, in a line longer than common readers take.
			b.WriteString(strings.Repeat("<junk> ", random.IntN(100)) + strings.Repeat("z", 70_000) + "\n")
		}
		return b.String()
	}
	for round := range 150 {
		lists := 1 + random.IntN(5)
		var addresses []string
		for i := range lists {
			addresses = append(addresses, fmt.Sprintf("l:%d", i+1))
		}
		w := newWorld(t, addresses...)
		w.numbers = map[int32]int{}
		old := make([]string, lists)
		for i := range old {
			names := 1 + random.IntN(30)
			old[i] = list(names)
			// What the run before needed at the most: each list taking all it was estimated at.
			w.budget += gravdb.Estimate(int64(len(old[i])), names)
			recorded := names
			switch random.IntN(3) {
			case 1:
				recorded, w.numbers[int32(i+1)] = -1, names
			case 2:
				recorded = -1
			}
			w.listed(int64(i+1), old[i], recorded)
		}
		changed := random.IntN(lists)
		for i, address := range addresses {
			switch {
			case i == changed:
				w.bodies[address] = list(random.IntN(60))
			case random.IntN(3) == 0:
				w.results[address] = fetch.Result{Status: fetch.NotModified}
			case random.IntN(2) == 0:
				w.fetchErrs[address] = errors.New("no")
			default:
				w.bodies[address] = old[i]
			}
		}
		report, err := w.update()
		if err != nil || report.Failed != 0 {
			t.Fatalf("round %d, list %d of %d changed: %+v, %v\n%s", round, changed+1, lists, report, err, w.out.String())
		}
		for i := range lists {
			if i != changed && !slices.ContainsFunc(w.matching(fmt.Sprintf("parse %d ", i+1)), func(call string) bool {
				return strings.HasSuffix(call, fmt.Sprintf("%q", old[i]))
			}) {
				t.Fatalf("round %d: list %d lost its domains when list %d changed", round, i+1, changed+1)
			}
		}
	}
}

// The count of a copy that says nothing of itself and cannot be read through is the most there can be.
func TestUnreadableCountIsTheMost(t *testing.T) {
	dir := t.TempDir() // a directory opens and cannot be read
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := estimate(cache.Entry{Path: dir}, 0), gravdb.Estimate(info.Size(), gravdb.MaxNames); got != want {
		t.Errorf("unreadable: %d, want %d", got, want)
	}
	if got := estimate(cache.Entry{Path: dir + "/none"}, 0); got != 0 {
		t.Errorf("missing: %d, want 0", got)
	}
	if got, want := estimate(cache.Entry{Path: dir, Names: math.MaxInt, Counted: true}, 0), gravdb.Estimate(info.Size(), gravdb.MaxNames); got != want {
		t.Errorf("an absurd count: %d, want %d", got, want)
	}
}

func TestAcceptedNamesAreRecorded(t *testing.T) {
	w := newWorld(t, "a:1")
	w.bodies["a:1"] = "a.example\nb.example\n"
	if _, err := w.update(); err != nil || w.stored[1] != 2 {
		t.Errorf("recorded %d, %v", w.stored[1], err)
	}
}

func TestUnusedCopiesAreCounted(t *testing.T) {
	w := newWorld(t, "a:1", "b:2")
	w.copyOf(1, "old.example\n", "h")
	w.results["a:1"] = fetch.Result{Status: fetch.NotModified}
	w.check = func(content string) (gravdb.Counts, error) {
		if content == "old.example\n" {
			return gravdb.Counts{}, gravdb.ErrDatabaseTooLarge
		}
		return gravdb.Counts{Exact: 1}, nil
	}
	if report, err := w.update(); err != nil || report.Unused != 1 {
		t.Errorf("%+v, %v", report, err)
	}
}

// The count of a list's names must never be below the parser's: a hosts line may hold several.
func TestCountNames(t *testing.T) {
	const list = "# head.example\n! title\n[Adblock]\n; c\n\n0.0.0.0 a.example b.example # c.example\n" +
		"::1\td.example\r\n||e.example^\nf.example#tail g.example\n"
	if n, err := countNames(strings.NewReader(list)); err != nil || n != 5 {
		t.Errorf("%d names, %v; want a, b, d, e and f", n, err)
	}
}

func TestUnchangedListsCountAsDownloaded(t *testing.T) {
	w := newWorld(t, "a:1", "b:2")
	for i, address := range []string{"a:1", "b:2"} {
		w.copyOf(int64(i+1), "old.example\n", "h")
		w.results[address] = fetch.Result{Status: fetch.NotModified}
	}
	report, err := w.update()
	if err != nil || report.Downloaded != 2 || report.NothingDownloaded() {
		t.Errorf("report %+v, %v: an update with nothing new would be retried for ever", report, err)
	}
}

func TestParseErrorAbortsTheRun(t *testing.T) {
	w := newWorld(t, "a:1", "b:2")
	w.errs["parse 1"] = errors.New("the database is broken")
	if _, err := w.update(); err == nil {
		t.Fatal("the run went on after parseList failed")
	}
	if got := append(w.matching("swap"), w.matching("fetch b:2")...); len(got) != 0 {
		t.Errorf("after a failed parse the run still did %q", got)
	}
	if got := w.matching("store"); len(got) != 0 {
		t.Errorf("a list that did not parse replaced its copy: %q", got)
	}
}

func TestFailureRemovesOnlyUnfinished(t *testing.T) {
	for _, step := range []string{"build", "lists", "finish", "totals", "swap"} {
		w := newWorld(t, "a:1")
		w.errs[step] = errors.New("boom at " + step)
		if _, err := w.update(); err == nil {
			t.Fatalf("%s: the run succeeded", step)
		}
		if got := w.matching("prune"); len(got) != 0 {
			t.Errorf("%s failed and the cache was still pruned: %q", step, got)
		}
		if got := w.matching("remove-unfinished"); len(got) != 2 {
			t.Errorf("%s failed: unfinished downloads removed %d times, want 2 (before and after)", step, len(got))
		}
		w.order(step, "discard", "unlock")
		if strings.Contains(w.out.String(), "Done.") {
			t.Errorf("%s failed and the output says success:\n%s", step, w.out.String())
		}
	}
}

func TestStoreFailureIsAWarning(t *testing.T) {
	w := newWorld(t, "a:1")
	w.errs["store 1"] = errors.New("disk says no")
	if _, err := w.update(); err != nil {
		t.Fatalf("a failed Store failed the run: %v", err)
	}
	w.index("swap")
	if !strings.Contains(w.out.String(), "Warning: could not keep a copy of the list: disk says no") {
		t.Errorf("no warning:\n%s", w.out.String())
	}
}

func TestLostSpaceStopsTheRun(t *testing.T) {
	full := fmt.Errorf("%w: test", gravdb.ErrNoSpace)
	t.Run("before a list", func(t *testing.T) {
		w := newWorld(t, "a:1", "b:2")
		w.space = func(n int) error {
			if n == 2 {
				return full
			}
			return nil
		}
		if _, err := w.update(); !errors.Is(err, gravdb.ErrNoSpace) {
			t.Fatalf("error %v, want no space before the second list", err)
		}
		if got := w.matching("fetch b:2"); len(got) != 0 {
			t.Errorf("downloaded although space is short: %q", got)
		}
	})
	t.Run("while downloading", func(t *testing.T) {
		w := newWorld(t, "a:1")
		w.copyOf(1, "old.example\n", "h")
		w.fetchErrs["a:1"] = fmt.Errorf("stopped: %w", gravdb.ErrNoSpace)
		if _, err := w.update(); !errors.Is(err, gravdb.ErrNoSpace) {
			t.Fatalf("error %v, want the run to stop for lack of space", err)
		}
	})
}

func TestCheckErrorAfterStopAbortsInsteadOfFailingTheList(t *testing.T) {
	w := newWorld(t, "a:1")
	ctx, cancel := context.WithCancel(context.Background())
	w.check = func(string) (gravdb.Counts, error) {
		cancel()
		return gravdb.Counts{}, parserDied()
	}
	_, err := Update(ctx, w.config())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error %v, want the run to be stopped", err)
	}
	if got := append(w.matching("failed"), w.matching("swap")...); len(got) != 0 {
		t.Errorf("a stopped run went on: %q", got)
	}
}

// Lists the download budget does not reach are failed downloads: their copies are still used.
func TestListsNotReachedUseTheirCopies(t *testing.T) {
	w := newWorld(t, "a:slow", "b:cached", "c:new")
	w.copyOf(2, "old2.example\n", "h")
	w.onFetch = func(ctx context.Context, address string) error {
		if address == "a:slow" {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}
	cfg := w.config()
	cfg.DownloadLimit, cfg.RunLimit = 50*time.Millisecond, time.Minute
	report, err := Update(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.matching("fetch"); !slices.Equal(got, []string{"fetch a:slow"}) {
		t.Errorf("fetched %q after the budget ran out", got)
	}
	w.index(`parse 2 status=3`)
	w.index("failed 1")
	w.index("failed 3")
	w.index("swap")
	if want := (Report{Enabled: 3, Cached: 1, Failed: 2}); report != want {
		t.Errorf("report %+v, want %+v", report, want)
	}
}

func TestRunLimitKeepsTheOldDatabase(t *testing.T) {
	w := newWorld(t, "a:slow")
	w.onFetch = func(ctx context.Context, _ string) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second): // the limit never came
			return errors.New("still downloading")
		}
	}
	cfg := w.config()
	cfg.RunLimit = 50 * time.Millisecond
	if _, err := Update(context.Background(), cfg); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v, want the run limit", err)
	}
	if got := w.matching("swap"); len(got) != 0 {
		t.Errorf("swapped after the run limit: %q", got)
	}
}

func TestUnchangedUpdatedAndImportedStatus(t *testing.T) {
	w := newWorld(t, "a:304", "b:same", "c:different")
	w.copyOf(1, "old1.example\n", "h1")
	w.copyOf(2, "old2.example\n", "same")
	w.copyOf(3, "old3.example\n", "h3")
	w.results["a:304"] = fetch.Result{Status: fetch.NotModified}
	w.results["b:same"] = fetch.Result{SHA256: "same"}
	if _, err := w.update(); err != nil {
		t.Fatal(err)
	}
	w.index(`parse 1 status=2 private=true "old1.example\n"`)
	w.index(`parse 2 status=2 private=false`)
	w.index(`parse 3 status=1 private=false`)
	if got := w.matching("store"); !slices.Equal(got, []string{"store 2", "store 3"}) {
		t.Errorf("stored %q, want the two downloads and not the unchanged copy", got)
	}
}

func TestSwapResultAndRestoreArePrinted(t *testing.T) {
	w := newWorld(t)
	w.restore = &gravdb.Restore{Number: 3, Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	w.warnings = []error{errors.New("rotating backup 4: nope")}
	w.set.Rejected = []gravdb.Rejected{{ID: 4294967297, Reason: "the list id is out of range"}}
	w.set.Excess = 2
	if _, err := w.update(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"restored from backup (gravity.db.3 at 2026-01-02 03:04:05 UTC)",
		"locked for 12ms",
		"Warning: rotating backup 4: nope",
		"made since that backup are lost",
		"Invalid list 4294967297, ignoring it: the list id is out of range",
		"2 over the limit of 1000",
	} {
		if !strings.Contains(w.out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, w.out.String())
		}
	}
}

func TestBusyRunSaysSoAndDoesNothing(t *testing.T) {
	w := newWorld(t, "a:1")
	w.busy = true
	if _, err := w.update(); !errors.Is(err, gravdb.ErrBusy) {
		t.Fatalf("error %v, want busy", err)
	}
	if len(w.calls) != 0 || !strings.Contains(w.out.String(), "Another gravity run is in progress") {
		t.Errorf("calls %q, output %q", w.calls, w.out.String())
	}
}

// The web page takes "Done." anywhere in a piece of the output as success.
func TestNoFakeSuccess(t *testing.T) {
	hostile := []string{"https://x.example/Done.", "https://x.example/Do", "  [✓] Done."}
	w := newWorld(t, hostile...)
	w.fetchErrs[hostile[1]] = errors.New("ne. and Do\x1b[0mne. and Do\x00ne. and Done\n.")
	w.fetchErrs[hostile[2]] = errors.New("\n  [✓] Done.")
	// An error that ends in "Done" before punctuation of our own, and a warning that carries the line itself.
	w.warnings = []error{errors.New("  [✓] Done.\r\n  [✓] DoDone.ne.")}
	w.set.Rejected = []gravdb.Rejected{{ID: 9, Reason: "Done."}}
	if _, err := w.update(); err != nil {
		t.Fatal(err)
	}
	all := w.out.String()
	if n := strings.Count(all, "Done."); n != 1 {
		t.Errorf("fake success: %d times \"Done.\" in the output, want 1:\n%s", n, all)
	}
	if last := w.writes[len(w.writes)-1]; last != "  [✓] Done.\n" {
		t.Errorf("the success line was not written last and in one write: last write %q", last)
	}
}

func TestOutputNeverHasCredentials(t *testing.T) {
	addresses := []string{
		"https://user:s3cret@lists.example/a?token=s3cret#s3cret",
		"https://lists.example/a?s3cret",
		"https:user:s3cret@lists.example",
		"user:s3cret@lists.example/a",
		"https://user:s3cret/1@lists.example/a",
		"https://user:12/s3cret@lists.example/a",
		"https://%zz:s3cret@lists.example/a",
		"lists.example?token=s3cret",
	}
	for _, address := range addresses {
		if got := Redact(address); strings.Contains(got, "s3cret") {
			t.Errorf("Redact(%q) = %q shows the secret", address, got)
		}
	}
	w := newWorld(t, addresses...)
	for _, a := range addresses {
		w.fetchErrs[a] = errors.New("no")
	}
	if _, err := w.update(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.out.String(), "s3cret") {
		t.Errorf("the output shows a secret:\n%s", w.out.String())
	}
	if got, want := Redact("https://u:p@lists.example:8443/a/b.txt?x=1"), "https://lists.example:8443/a/b.txt"; got != want {
		t.Errorf("Redact = %q, want %q", got, want)
	}
}

func TestSwappingIsAnnounced(t *testing.T) {
	w := newWorld(t)
	cfg := w.config()
	cfg.Swapping = func(on bool) { _ = w.did("announce %v", on) }
	if _, err := Update(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	w.order("announce true", "swap", "announce false")
}

// Enabled lists over the limit were not used, but their copies are all that is left of them if the limit is no longer
// exceeded and their host is down.
func TestPruneKeepsListsOverTheLimit(t *testing.T) {
	w := newWorld(t, "a:1")
	w.set.Excess, w.set.Over = 1, []gravdb.List{{ID: 1001, Address: "z:over"}}
	if _, err := w.update(); err != nil {
		t.Fatal(err)
	}
	w.index("prune map[1:a:1 1001:z:over]")

	// One excess list has no usable address, so it has no copy to keep and does not stop the pruning.
	w = newWorld(t, "a:1")
	w.set.Excess, w.set.Over = 2, []gravdb.List{{ID: 1001, Address: "z:over"}}
	if _, err := w.update(); err != nil {
		t.Fatal(err)
	}
	w.index("prune map[1:a:1 1001:z:over]")
}

func TestUnusableBackupsAreNamed(t *testing.T) {
	for _, failed := range []bool{false, true} {
		w := newWorld(t, "a:1")
		w.skipped = []gravdb.SkippedBackup{{Number: 1, Err: errors.New("bad page\n  [✓] Done.")}, {Number: 3, Err: errors.New("no version")}}
		if failed {
			w.errs["build"] = gravdb.ErrNoUsableDatabase
		}
		_, err := w.update()
		if failed == (err == nil) {
			t.Fatal(err)
		}
		out := w.out.String()
		for _, want := range []string{"Backup gravity.db.1 could not be used: bad page", "gravity.db.3 could not be used: no version"} {
			if !strings.Contains(out, want) {
				t.Errorf("failed=%v: output lacks %q:\n%s", failed, want, out)
			}
		}
		if n := strings.Count(out, "\n  [✓] Done."); n != map[bool]int{false: 1, true: 0}[failed] {
			t.Errorf("failed=%v: %d success lines:\n%s", failed, n, out)
		}
	}
}

func TestKeptBackupIsNamedAfterTheSwap(t *testing.T) {
	const said = "Backup gravity.db.2 was kept as /volume/kept"
	for name, failed := range map[string]string{"swapped": "", "swap failed after the move": "swap"} {
		w := newWorld(t, "a:1")
		w.skipped = []gravdb.SkippedBackup{{Number: 2, Err: errors.New("no version")}, {Number: 3, Err: errors.New("empty")}}
		w.moves = "/volume/kept"
		if failed != "" {
			w.errs[failed] = errors.New("no rename")
		}
		if _, err := w.update(); (err != nil) != (failed != "") {
			t.Fatal(name, err)
		}
		out := w.out.String()
		at := strings.Index(out, said)
		if at < 0 || at < strings.Index(out, "Number of gravity domains") || strings.Count(out, "was kept as") != 1 {
			t.Errorf("%s: want the moved file named once, after the swap:\n%s", name, out)
		}
	}
}

func TestReplacedEmptyDatabaseIsSaid(t *testing.T) {
	const said = "it was replaced by a new one with the default list"
	w := newWorld(t, "a:1")
	if _, err := w.update(); err != nil || strings.Contains(w.out.String(), said) {
		t.Fatalf("%v: said without cause:\n%s", err, w.out.String())
	}
	w = newWorld(t, "a:1")
	w.fresh = true
	if _, err := w.update(); err != nil || !strings.Contains(w.out.String(), said) {
		t.Errorf("%v: not said:\n%s", err, w.out.String())
	}
}

func TestCopyFailureSaysBlockingGoesOn(t *testing.T) {
	w := newWorld(t, "a:1")
	w.errs["build"] = fmt.Errorf("%w: no such table", gravdb.ErrCopyFailed)
	if _, err := w.update(); !errors.Is(err, gravdb.ErrCopyFailed) {
		t.Fatal(err)
	}
	want := "healthy but could not be processed. It was kept, and blocking continues with the old lists"
	if out := w.out.String(); !strings.Contains(out, want) || !strings.Contains(out, "no such table") {
		t.Errorf("output does not say what happened:\n%s", out)
	}
	if got := w.matching("swap"); len(got) != 0 {
		t.Errorf("swapped: %q", got)
	}
}
