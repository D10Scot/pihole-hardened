package run

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/cache"
	"github.com/D10Scot/pihole-hardened/gravity/internal/fetch"
	"github.com/D10Scot/pihole-hardened/gravity/internal/ftl"
	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
)

// These runs use the real database, parser and lists cache; only the servers are made up.

// served answers each address with its body, or as told.
type served struct {
	bodies    map[string]string
	answers   map[string]fetch.Status
	downloads map[string]error
}

func (s *served) Fetch(_ context.Context, address string, _ fetch.Validators, w io.Writer,
	space func() error) (fetch.Result, error) {
	if err := s.downloads[address]; err != nil {
		return fetch.Result{}, err
	}
	if s.answers[address] == fetch.NotModified {
		return fetch.Result{Status: fetch.NotModified}, nil
	}
	// As the real one does: space is looked at while the body is written.
	for body := s.bodies[address]; body != ""; {
		n := min(len(body), 1<<20)
		if _, err := io.WriteString(w, body[:n]); err != nil {
			return fetch.Result{}, err
		}
		if err := space(); err != nil {
			return fetch.Result{}, fmt.Errorf("stopped: %w", err)
		}
		body = body[n:]
	}
	return fetch.Result{Status: fetch.Modified}, nil
}

type volume struct {
	t      *testing.T
	dir    string
	binary string
	limit  int64
	free   func(string) (uint64, error)
	// tmpfs is set when the volume is a real one.
	tmpfs   string
	servers served
	out     bytes.Buffer
}

// newVolume is a database with the given number of block lists, at the addresses l:1, l:2 and so on. dir may be "".
func newVolume(t *testing.T, dir string, lists int) *volume {
	t.Helper()
	v := &volume{t: t, dir: dir, binary: os.Getenv("PIHOLE_FTL")}
	if v.binary == "" {
		v.binary = "/usr/local/bin/pihole-FTL"
	}
	if dir == "" {
		v.dir = t.TempDir()
	}
	v.servers = served{bodies: map[string]string{}, answers: map[string]fetch.Status{}, downloads: map[string]error{}}
	db := v.database()
	lock, err := db.Lock()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := db.Create(context.Background(), lock); err != nil {
		t.Fatal(err)
	}
	insert := "DELETE FROM adlist;"
	for id := 1; id <= lists; id++ {
		insert += fmt.Sprintf("INSERT INTO adlist (id, address) VALUES (%d, 'l:%d');", id, id)
	}
	v.sql(insert)
	return v
}

func (v *volume) database() *gravdb.DB {
	v.t.Helper()
	db, err := gravdb.New(gravdb.Config{Dir: v.dir, FTL: ftl.Runner{Binary: v.binary}, SQL: os.DirFS("../../sql"),
		Free: v.free, MaxDatabase: v.limit})
	if err != nil {
		v.t.Fatal(err)
	}
	return db
}

func (v *volume) sql(query string) string {
	v.t.Helper()
	out, err := exec.Command(v.binary, "sqlite3", "-ni", filepath.Join(v.dir, "gravity.db"), query).CombinedOutput()
	if err != nil {
		v.t.Fatalf("%s: %v: %s", query, err, out)
	}
	return strings.TrimSpace(string(out))
}

// names is how many rows each list has in the database.
func (v *volume) names(id int) string {
	return v.sql(fmt.Sprintf("SELECT count(*) FROM gravity WHERE adlist_id = %d;", id))
}

func (v *volume) update() (Report, error) {
	v.out.Reset()
	return Update(context.Background(), Config{DB: Gravity(v.database()), Fetcher: &v.servers, Out: NewPrinter(&v.out),
		OpenCache: func() (Cache, error) { return cache.Open(filepath.Join(v.dir, "listsCache")) }})
}

// used is the bytes in the files of the volume.
func (v *volume) used() (used int64) {
	_ = filepath.WalkDir(v.dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				used += info.Size()
			}
		}
		return nil
	})
	return used
}

// forget removes the recorded estimate of a copy, as of one that has none.
func (v *volume) forget(id int) {
	v.t.Helper()
	path := filepath.Join(v.dir, "listsCache", fmt.Sprintf("list.%d.json", id))
	content, err := os.ReadFile(path)
	if err != nil {
		v.t.Fatal(err)
	}
	var meta map[string]any
	if err := json.Unmarshal(content, &meta); err != nil || meta["estimate"] == nil {
		v.t.Fatalf("no estimate in %s: %v", content, err)
	}
	delete(meta, "estimate")
	content, _ = json.Marshal(meta)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		v.t.Fatal(err)
	}
}

// generated is a list of the kinds that are stored longer, or take more room, than their file suggests.
func generated(random *rand.Rand, names int) string {
	kind := random.IntN(6)
	var b strings.Builder
	for i := range names {
		n := fmt.Sprintf("%x-%x", i, random.IntN(1<<20))
		switch kind {
		case 0:
			fmt.Fprintf(&b, "%s.example\n", n)
		case 1:
			fmt.Fprintf(&b, "%s%s.㌖㌖.example\n", strings.Repeat("㍿", 1+random.IntN(8)), n)
		case 2:
			label := strings.Repeat("x", 60)
			fmt.Fprintf(&b, "%.50s.%s.%s.%s.example\n", n+label, label, label, label)
		case 3:
			fmt.Fprintf(&b, "||%s.ü.example^\n", n)
		case 4:
			fmt.Fprintf(&b, "0.0.0.0 a%s.example b%s.example # c\n", n, n)
		default:
			fmt.Fprintf(&b, "# %s\n<junk> <junk>\n%s.example\n", strings.Repeat("comment ", random.IntN(100)), n)
		}
	}
	return b.String()
}

func longNames(n int) string {
	var b strings.Builder
	label := strings.Repeat("x", 47)
	for i := range n {
		fmt.Fprintf(&b, "%06x.%s.%s.%s.%s.%s.example\n", i, label, label, label, label, label)
	}
	return b.String()
}

// TestNoListCostsAnotherItsDomains (R13): for any lists that fitted in the run before, whatever one of them brings now,
// no other loses its domains. The size limit is the least the old lists are sure to fit in.
func TestNoListCostsAnotherItsDomains(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for round := range 40 {
		lists := 2 + random.IntN(3)
		v := newVolume(t, "", lists)
		empty, err := os.Stat(filepath.Join(v.dir, "gravity.db"))
		if err != nil {
			t.Fatal(err)
		}
		v.limit = 2 * empty.Size()
		for id := 1; id <= lists; id++ {
			address := fmt.Sprintf("l:%d", id)
			v.servers.bodies[address] = generated(random, 200+random.IntN(1500))
			file := filepath.Join(t.TempDir(), "list")
			if err := os.WriteFile(file, []byte(v.servers.bodies[address]), 0o600); err != nil {
				t.Fatal(err)
			}
			v.limit += v.costOf(file)
		}
		if report, err := v.update(); err != nil || report.Downloaded != lists {
			t.Fatalf("round %d, before: %+v, %v\n%s", round, report, err, v.out.String())
		}
		before := make([]string, lists+1)
		for id := 1; id <= lists; id++ {
			before[id] = v.names(id)
			if random.IntN(3) == 0 {
				v.forget(id)
			}
		}
		changed := 1 + random.IntN(lists)
		for id := 1; id <= lists; id++ {
			address := fmt.Sprintf("l:%d", id)
			switch {
			case id == changed && random.IntN(2) == 0:
				v.servers.bodies[address] = generated(random, random.IntN(4000))
			case id == changed:
				// Long names, whose estimate the database comes closest to, in any amount up to what the limit holds.
				v.servers.bodies[address] = longNames(random.IntN(int(v.limit/600) + 1))
			case random.IntN(3) == 0:
				v.servers.answers[address] = fetch.NotModified
			case random.IntN(2) == 0:
				v.servers.downloads[address] = errors.New("no")
			}
		}
		report, err := v.update()
		if err != nil {
			t.Fatalf("round %d, list %d of %d changed: %+v, %v\n%s", round, changed, lists, report, err, v.out.String())
		}
		for id := 1; id <= lists; id++ {
			if id != changed && v.names(id) != before[id] {
				t.Fatalf("round %d: list %d has %s names, had %s, when list %d changed\n%s",
					round, id, v.names(id), before[id], changed, v.out.String())
			}
		}
	}
}

// counted is what the parser accepts from a file.
func (v *volume) counted(file string) (exact, abp int) {
	v.t.Helper()
	out, err := exec.Command(v.binary, "gravity", "checkList", file).CombinedOutput()
	if err != nil {
		v.t.Fatal(err)
	}
	line := out[bytes.LastIndex(out, []byte("Parsed ")):]
	if _, err := fmt.Sscanf(string(line), "Parsed %d exact domains and %d ABP-style", &exact, &abp); err != nil {
		v.t.Fatalf("%s: %v", line, err)
	}
	return exact, abp
}

// costOf is the estimate of a file that holds only accepted names and what the parser skips.
func (v *volume) costOf(file string) int64 {
	v.t.Helper()
	exact, abp := v.counted(file)
	cost, err := gravdb.FileEstimate(file, exact+abp)
	if err != nil {
		v.t.Fatal(err)
	}
	return cost
}

// TestGrownListOnASmallVolume (R13): a list that no longer fits on the volume fails alone, whether it is the check or
// the download that runs out of space, and the run stops only without the reserve. GRAVITY_SMALLFS names a directory on
// a small volume, such as a tmpfs of 220 MiB, for a run that asks the file system itself.
func TestGrownListOnASmallVolume(t *testing.T) {
	small := "a.example\nb.example\n"
	for name, grown := range map[string]int{"refused by the check": 120_000, "download hits the reserve": 1_500_000} {
		t.Run(name, func(t *testing.T) {
			v := smallVolume(t, 3)
			v.capped(12 << 20)
			for _, address := range []string{"l:1", "l:2", "l:3"} {
				v.servers.bodies[address] = small
			}
			if report, err := v.update(); err != nil || report.Downloaded != 3 {
				t.Fatalf("before: %+v, %v\n%s", report, err, v.out.String())
			}
			var b strings.Builder
			for i := range grown {
				fmt.Fprintf(&b, "%x.grown.example\n", i)
			}
			v.servers.bodies["l:2"] = b.String()
			report, err := v.update()
			if err != nil || report.Cached != 1 || report.Downloaded != 2 || report.Failed != 0 {
				t.Fatalf("%+v, %v\n%s", report, err, v.out.String())
			}
			for id := 1; id <= 3; id++ {
				if v.names(id) != "2" {
					t.Errorf("list %d has %s names, want 2\n%s", id, v.names(id), v.out.String())
				}
			}
			copied, err := os.ReadFile(filepath.Join(v.dir, "listsCache", "list.2.domains"))
			if err != nil || string(copied) != small {
				t.Errorf("the good copy was replaced: %d bytes, %v", len(copied), err)
			}
		})
	}
}

// named is a list of n names, told apart by tag.
func named(tag string, n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "%x.%s.example\n", i, tag)
	}
	return b.String()
}

// capped leaves so many bytes free above the reserve, whatever is on the volume now.
func (v *volume) capped(headroom int64) {
	v.t.Helper()
	if v.tmpfs == "" {
		capacity := v.used() + gravdb.Reserve + headroom
		v.free = func(string) (uint64, error) { return uint64(max(0, capacity-v.used())), nil }
		return
	}
	// A file of the volume's own takes up the rest.
	ballast := filepath.Join(v.dir, "ballast")
	if err := os.RemoveAll(ballast); err != nil {
		v.t.Fatal(err)
	}
	rest := v.statfs() - gravdb.Reserve - headroom
	if rest < 0 {
		v.t.Fatalf("the volume is too small for %d bytes above the reserve", headroom)
	}
	f, err := os.Create(ballast)
	if err != nil {
		v.t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Fallocate(int(f.Fd()), 0, 0, max(rest, 1)); err != nil {
		v.t.Fatal(err)
	}
}

func (v *volume) statfs() int64 {
	var s syscall.Statfs_t
	if err := syscall.Statfs(v.dir, &s); err != nil {
		v.t.Fatal(err)
	}
	return int64(s.Bavail) * int64(s.Bsize)
}

func (v *volume) available() int64 {
	if v.free == nil {
		return v.statfs()
	}
	free, _ := v.free(v.dir)
	return int64(free)
}

// watched runs an update and returns the least that was free while it ran. On a real volume that includes SQLite's
// temporary files; the made-up one sees only the files with names.
func (v *volume) watched() (least int64, report Report, err error) {
	stop, done := make(chan struct{}), make(chan struct{})
	least = v.available()
	go func() {
		defer close(done)
		for {
			least = min(least, v.available())
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()
	report, err = v.update()
	close(stop)
	<-done
	return least, report, err
}

// accepted is how many names the parser takes from a content.
func (v *volume) accepted(content string) string {
	v.t.Helper()
	file := filepath.Join(v.t.TempDir(), "list")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		v.t.Fatal(err)
	}
	exact, abp := v.counted(file)
	return strconv.Itoa(exact + abp)
}

// smallVolume is a volume with room for headroom bytes above the reserve: a directory of GRAVITY_SMALLFS, or a made-up
// one.
func smallVolume(t *testing.T, lists int) *volume {
	t.Helper()
	dir := os.Getenv("GRAVITY_SMALLFS")
	if dir != "" {
		var err error
		if dir, err = os.MkdirTemp(dir, "volume"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
	}
	v := newVolume(t, dir, lists)
	v.tmpfs = dir
	return v
}

// TestSmallVolumes (R13), for random volumes, lists and growth over three runs: no list loses its domains through
// another's content; after a run that completed, the next two complete if only list content changed; and the reserve
// is not used up. A last run on a volume that other things have filled keeps every list or the old database.
func TestSmallVolumes(t *testing.T) {
	random := rand.New(rand.NewPCG(3, 4))
	for round := range 30 {
		lists := 2 + random.IntN(2)
		v := smallVolume(t, lists)
		headroom := int64(2+random.IntN(30)) << 20
		v.capped(headroom)
		// An estimate is some 150 bytes a name, and one list takes up to about the whole headroom.
		names := func() int { return random.IntN(int(headroom/250) + 1) }
		had := make([]string, lists+1)
		check := func(run int, changed map[int]string) {
			least, report, err := v.watched()
			if err != nil {
				t.Fatalf("round %d run %d, %d MiB: %+v, %v\n%s", round, run, headroom>>20, report, err, v.out.String())
			}
			// A download is looked at every so often, and may be that far into the reserve.
			if least < gravdb.Reserve-2<<20 {
				t.Fatalf("round %d run %d: only %d bytes were free", round, run, least)
			}
			for id := 1; id <= lists; id++ {
				got := v.names(id)
				if now, ok := changed[id]; got != had[id] && !(ok && got == now) && run > 1 {
					t.Fatalf("round %d run %d: list %d has %s names, had %s\n%s", round, run, id, got, had[id], v.out.String())
				}
				had[id] = got
			}
		}
		for id := 1; id <= lists; id++ {
			v.servers.bodies[fmt.Sprintf("l:%d", id)] = generated(random, names())
		}
		check(1, nil)
		for run := 2; run <= 3; run++ {
			changed := map[int]string{}
			for id := 1; id <= lists; id++ {
				address := fmt.Sprintf("l:%d", id)
				delete(v.servers.answers, address)
				delete(v.servers.downloads, address)
				switch random.IntN(4) {
				case 0: // the same content again
				case 1:
					if had[id] != "0" {
						v.servers.answers[address] = fetch.NotModified
					}
				case 2:
					v.servers.downloads[address] = errors.New("no")
				default:
					v.servers.bodies[address] = generated(random, 2*names())
				}
				changed[id] = v.accepted(v.servers.bodies[address])
			}
			check(run, changed)
		}
		for id := 1; id <= lists; id++ {
			v.servers.downloads[fmt.Sprintf("l:%d", id)] = errors.New("no")
		}
		v.capped(int64(random.IntN(int(headroom / 2))))
		if _, err := v.update(); err != nil && !errors.Is(err, gravdb.ErrNoSpace) {
			t.Fatalf("round %d, filled up: %v\n%s", round, err, v.out.String())
		}
		for id := 1; id <= lists; id++ {
			if got := v.names(id); got != had[id] {
				t.Fatalf("round %d, filled up: list %d has %s names, had %s\n%s", round, id, got, had[id], v.out.String())
			}
		}
		// A real volume is small: the next round needs what this one took.
		if v.tmpfs != "" {
			if err := os.RemoveAll(v.tmpfs); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestGrowthLeavesRoomForTheNextRun (R13): a list that grows step by step until it is refused never leaves a volume on
// which the run after it fails.
func TestGrowthLeavesRoomForTheNextRun(t *testing.T) {
	v := smallVolume(t, 2)
	v.servers.bodies["l:1"], v.servers.bodies["l:2"] = "a.example\n", named("grown", 1000)
	v.capped(30 << 20)
	if report, err := v.update(); err != nil || report.Downloaded != 2 {
		t.Fatalf("before: %+v, %v\n%s", report, err, v.out.String())
	}
	refused := false
	for n := 10_000; !refused; n += 10_000 {
		v.servers.bodies["l:2"] = named("grown", n)
		report, err := v.update()
		if err != nil {
			t.Fatalf("growing to %d names: %+v, %v\n%s", n, report, err, v.out.String())
		}
		refused = report.Cached > 0
		v.servers.answers["l:1"], v.servers.answers["l:2"] = fetch.NotModified, fetch.NotModified
		if report, err := v.update(); err != nil || report.Failed != 0 {
			t.Fatalf("the run after growing to %d names: %+v, %v\n%s", n, report, err, v.out.String())
		}
		clear(v.servers.answers)
	}
}

// TestCopyWithoutSpaceStopsTheRun (R13): a list that fitted before must not be dropped because the volume has filled up.
func TestCopyWithoutSpaceStopsTheRun(t *testing.T) {
	v := newVolume(t, "", 2)
	v.servers.bodies["l:1"], v.servers.bodies["l:2"] = "a.example\n", named("large", 100_000)
	if report, err := v.update(); err != nil || report.Downloaded != 2 {
		t.Fatalf("before: %+v, %v\n%s", report, err, v.out.String())
	}
	v.capped(5 << 20)
	v.servers.answers["l:1"], v.servers.answers["l:2"] = fetch.NotModified, fetch.NotModified
	_, err := v.update()
	if !errors.Is(err, gravdb.ErrNoSpace) {
		t.Errorf("error %v, want the run to stop for lack of space\n%s", err, v.out.String())
	}
	if v.names(1) != "1" || v.names(2) != "100000" {
		t.Errorf("the old database was not kept: %s and %s names", v.names(1), v.names(2))
	}
	if !strings.Contains(v.out.String(), "Free space on the volume") {
		t.Errorf("the output does not say what to do:\n%s", v.out.String())
	}
}

// TestCopyIsCheckedWithoutTheDownload: a download that is not used is gone before the copy has to fit.
func TestCopyIsCheckedWithoutTheDownload(t *testing.T) {
	for name, body := range map[string]string{
		"refused for space":   named("refused", 500_000),
		"large without names": strings.Repeat("# nothing but a comment\n", 450_000),
	} {
		t.Run(name, func(t *testing.T) {
			v := newVolume(t, "", 1)
			v.servers.bodies["l:1"] = named("kept", 50_000)
			if report, err := v.update(); err != nil || report.Downloaded != 1 {
				t.Fatalf("before: %+v, %v\n%s", report, err, v.out.String())
			}
			// Room for the copy, which takes about 9 MiB, but not beside the download of 10.
			v.capped(14 << 20)
			v.servers.bodies["l:1"] = body
			report, err := v.update()
			if err != nil || report.Cached != 1 || v.names(1) != "50000" {
				t.Errorf("%+v, %v, %s names\n%s", report, err, v.names(1), v.out.String())
			}
		})
	}
}

// TestListGrowsUntilRefused (R13): the international list, stored far longer than its file and last in line, keeps its
// names at every size the list before it can reach.
func TestListGrowsUntilRefused(t *testing.T) {
	var idn strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&idn, "%s%x.example\n", strings.Repeat("㍿", 8), i)
	}
	v := newVolume(t, "", 2)
	v.servers.bodies["l:1"], v.servers.bodies["l:2"] = "a.example\n", idn.String()
	v.limit = 8 << 20
	if report, err := v.update(); err != nil || report.Downloaded != 2 {
		t.Fatalf("before: %+v, %v\n%s", report, err, v.out.String())
	}
	v.servers.answers["l:2"] = fetch.NotModified
	refused := false
	for n := 500; !refused; n += 250 {
		v.servers.bodies["l:1"] = longNames(n)
		report, err := v.update()
		if err != nil || v.names(2) != "2000" {
			t.Fatalf("list 1 with %d names: list 2 has %s of 2000: %+v, %v\n%s", n, v.names(2), report, err, v.out.String())
		}
		refused = report.Cached > 0
	}
}

// backups is the content of every file in the backup directory.
func (v *volume) backups() map[string]string {
	v.t.Helper()
	dir := filepath.Join(v.dir, "gravity_backups")
	entries, err := os.ReadDir(dir)
	if err != nil {
		v.t.Fatal(err)
	}
	found := map[string]string{}
	for _, e := range entries {
		content, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			v.t.Fatal(err)
		}
		found[e.Name()] = string(content)
	}
	return found
}

// TestOfflineRunsLeaveTheBackups (R10): hours of retries without a network must not replace the backups.
func TestOfflineRunsLeaveTheBackups(t *testing.T) {
	v := newVolume(t, "", 1)
	v.servers.bodies["l:1"] = "a.example\n"
	for _, comment := range []string{"first", "second"} {
		v.sql("UPDATE adlist SET comment = '" + comment + "';")
		if _, err := v.update(); err != nil {
			t.Fatal(err)
		}
	}
	before := v.backups()
	v.sql("UPDATE adlist SET comment = 'offline';")
	v.servers.downloads["l:1"] = errors.New("no network")
	for range 10 {
		if _, err := v.update(); err != nil {
			t.Fatal(err)
		}
	}
	if after := v.backups(); len(before) != 2 || !maps.Equal(before, after) {
		t.Errorf("backups %v, want the two from before: %v", slices.Collect(maps.Keys(after)), slices.Collect(maps.Keys(before)))
	}
	delete(v.servers.downloads, "l:1")
	if _, err := v.update(); err != nil || len(v.backups()) != 3 {
		t.Errorf("after a run that downloaded: %d backups, %v", len(v.backups()), err)
	}
}
