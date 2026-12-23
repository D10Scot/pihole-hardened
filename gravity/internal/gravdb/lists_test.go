package gravdb

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestListRowValidation (R07).
func TestListRowValidation(t *testing.T) {
	t.Parallel()
	dir := emptyDir(t)
	live := filepath.Join(dir, "gravity.db")
	quoted := []string{"https://ok.example/list", `https://q.example/'";DROP/**/TABLE/**/adlist;--`, ".shell",
		"https://p.example/a|b"}
	for i, a := range quoted {
		mustSQL(t, live, fmt.Sprintf("INSERT INTO adlist (id, address) VALUES (%d, '%s');",
			i+1, strings.ReplaceAll(a, "'", "''")))
	}
	mustSQL(t, live, `INSERT INTO adlist (id, address) VALUES
		(10, 'https://nl.example/' || char(10) || '11|0|41'), (11, 'https://sp.example/a b'),
		(12, 'https://nul.example/' || char(0) || 'x'), (13, ''), (14, printf('https://long.example/%.*c', 4097, 'x')),
		(15, printf('https://edge.example/%.*c', 4075, 'x')),
		(2147483647, 'https://max.example/'), (2147483648, 'https://over.example/'), (4294967297, 'https://wrap.example/'),
		(0, 'https://zero.example/'), (-1, 'https://neg.example/');
		INSERT INTO adlist (id, address, type) VALUES (20, 'https://t2.example/', 2),
		(21, 'https://tt.example/', '0|41' || char(10) || '5|0|42');`)
	d := newDB(t, dir)
	u := built(t, d)
	set, err := u.Lists(bg)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range set.Lists {
		got = append(got, strconv.Itoa(int(l.ID)))
	}
	if want := "1 2 3 4 15 2147483647"; strings.Join(got, " ") != want {
		t.Errorf("accepted ids %v, want %s", got, want)
	}
	for i, a := range quoted {
		if i < len(set.Lists) && set.Lists[i].Address != a {
			t.Errorf("address %d = %q, want %q", i+1, set.Lists[i].Address, a)
		}
	}
	var rejected []int64
	for _, r := range set.Rejected {
		rejected = append(rejected, r.ID)
	}
	if want := "[-1 0 10 11 12 13 14 20 21 2147483648 4294967297]"; fmt.Sprint(rejected) != want {
		t.Errorf("rejected ids %v, want %s", rejected, want)
	}
	if got := mustSQL(t, d.tempPath(), "SELECT status FROM adlist WHERE id IN (10, 4294967297);"); got != "4\n4" {
		t.Errorf("status of rejected lists = %q, want 4", got)
	}
}

func TestMoreThanMaxLists(t *testing.T) {
	t.Parallel()
	dir := emptyDir(t)
	mustSQL(t, filepath.Join(dir, "gravity.db"), `WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c
		WHERE i<2005) INSERT INTO adlist (id, address, number) SELECT i, 'https://l.example/'||i, 9 FROM c;
		UPDATE adlist SET address = 'no good' WHERE id = 1003;`)
	d := newDB(t, dir)
	u := built(t, d)
	set, err := u.Lists(bg)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Lists) != MaxLists || set.Excess != 1005 {
		t.Fatalf("%d lists and %d excess, want %d and 1005", len(set.Lists), set.Excess, MaxLists)
	}
	// The caller keeps the cached copies of these. The row that fails the checks is not among them.
	if len(set.Over) != 1004 || set.Over[0] != (List{ID: 1001, Kind: Block, Address: "https://l.example/1001"}) ||
		set.Over[2].ID != 1004 || set.Over[1003].ID != 2005 || len(set.Rejected) != 0 {
		t.Errorf("%d over the limit, rejected %v", len(set.Over), set.Rejected)
	}
	got := mustSQL(t, d.tempPath(), "SELECT count(*), min(id), max(number) FROM adlist WHERE status = 4;")
	if got != "1005|1001|0" {
		t.Errorf("excess lists recorded as %q, want 1005|1001|0", got)
	}
}

func listFile(t *testing.T, content string) string {
	t.Helper()
	return writeFile(t, filepath.Join(t.TempDir(), "list"), content)
}

func twoLists(t *testing.T) (*DB, *Update, List, List) {
	t.Helper()
	dir := userDir(t)
	mustSQL(t, filepath.Join(dir, "gravity.db"), "UPDATE adlist SET date_updated = 111, number = 7;")
	d := newDB(t, dir)
	u := built(t, d)
	set, err := u.Lists(bg)
	if err != nil || len(set.Lists) != 2 || set.Lists[0].Kind != Block || set.Lists[1].Kind != Allow {
		t.Fatalf("Lists = %+v, %v", set, err)
	}
	return d, u, set.Lists[0], set.Lists[1]
}

// TestAbpAndAllowlists (R08).
func TestAbpAndAllowlists(t *testing.T) {
	t.Parallel()
	d, u, block, allow := twoLists(t)
	blockFile := listFile(t, "a.example\n||abp.example^\n0.0.0.0 hosts.example\n<b>\n")
	allowFile := listFile(t, "good.example\n@@||abpallow.example^\n")
	c, err := u.CheckList(bg, block, blockFile, nil)
	if err != nil || uncosted(c) != (Counts{Exact: 2, ABP: 1, Invalid: 1}) {
		t.Fatalf("CheckList = %+v, %v", c, err)
	}
	c, err = u.CheckList(bg, allow, allowFile, nil)
	if err != nil || uncosted(c) != (Counts{Exact: 1, ABP: 1}) {
		t.Fatalf("CheckList of the allow list = %+v, %v", c, err)
	}
	for l, file := range map[List]string{block: blockFile, allow: allowFile} {
		if _, err := u.Parse(bg, l, file, StatusUpdated, false); err != nil {
			t.Fatal(err)
		}
	}
	got := mustSQL(t, d.tempPath(), `SELECT domain FROM gravity ORDER BY domain;
		SELECT domain FROM antigravity ORDER BY domain;
		SELECT value FROM info WHERE property = 'abp_domains';
		SELECT number, invalid_domains, abp_entries, status, date_updated > 111 FROM adlist ORDER BY id;`)
	want := "a.example\nhosts.example\n||abp.example^\n@@||abpallow.example^\ngood.example\n1\n3|1|1|1|1\n2|0|1|1|1"
	if got != want {
		t.Errorf("temporary database:\n%s\nwant:\n%s", got, want)
	}
}

func TestStatusIsSetBeforeParsing(t *testing.T) {
	t.Parallel()
	d, u, block, allow := twoLists(t)
	// As after a run that found both lists changed: the parser would read this 1 if it ran before the new status.
	mustSQL(t, d.tempPath(), "UPDATE adlist SET status = 1;")
	if _, err := u.Parse(bg, block, listFile(t, "a.example\n"), StatusUnchanged, false); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Parse(bg, allow, listFile(t, "b.example\n"), StatusCached, false); err != nil {
		t.Fatal(err)
	}
	got := mustSQL(t, d.tempPath(), "SELECT status, date_updated, number FROM adlist ORDER BY id;")
	if got != "2|111|1\n3|111|1" {
		t.Errorf("got %q; date_updated moves only for an updated list: was the status written after parsing?", got)
	}
	mustSQL(t, d.tempPath(), "UPDATE adlist SET status = 2;")
	if _, err := u.Parse(bg, block, listFile(t, "a.example\n"), StatusUpdated, false); err != nil {
		t.Fatal(err)
	}
	if got := mustSQL(t, d.tempPath(), "SELECT date_updated > 111 FROM adlist WHERE id = 1;"); got != "1" {
		t.Error("date_updated did not move for an updated list: was the status written after parsing?")
	}
	if err := u.Failed(bg, block); err != nil {
		t.Fatal(err)
	}
	got = mustSQL(t, d.tempPath(), "SELECT status, number, invalid_domains FROM adlist WHERE id = 1;")
	if got != "4|0|0" {
		t.Errorf("failed list recorded as %q", got)
	}
	if _, err := u.Parse(bg, block, listFile(t, "a.example\n"), StatusFailed, false); err == nil {
		t.Error("a failed list must not be parsed")
	}
}

// TestParserNeverSeesTheAddress (R08, R12): rejected lines are not echoed for a private list.
func TestParserNeverSeesTheAddress(t *testing.T) {
	t.Parallel()
	_, u, block, _ := twoLists(t)
	file := listFile(t, "ok.example\nsecret_token=hunter2!\nDone.\n")
	public, err := u.Parse(bg, block, file, StatusUpdated, false)
	if err != nil || !strings.Contains(public, "hunter2") || strings.Contains(public, "Done.") {
		t.Errorf("public report = %q, %v; want the sample, without the success word", public, err)
	}
	private, err := u.Parse(bg, block, file, StatusUpdated, true)
	if err != nil || strings.Contains(private, "hunter2") || !strings.Contains(private, "Parsed 1 exact") {
		t.Errorf("private report = %q, %v; want counts only", private, err)
	}
}

// TestCheckListFailures (R08): each is a failed download, never a result. This binary stands in for FTL.
func TestCheckListFailures(t *testing.T) {
	t.Parallel()
	_, u, block, _ := twoLists(t)
	real := u.db.runner.Binary
	self, _ := os.Executable()
	u.db.runner.Binary = self
	for _, mode := range []string{"crash", "silent"} {
		if c, err := u.CheckList(bg, block, listFile(t, mode), nil); err == nil {
			t.Errorf("%s: CheckList returned %+v and no error", mode, c)
		}
	}
	ctx, cancel := context.WithTimeout(bg, 300*time.Millisecond)
	defer cancel()
	if _, err := u.CheckList(ctx, block, listFile(t, "hang"), nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("hang: err = %v, want the deadline", err)
	}
	u.db.runner.Binary = real
	if _, err := u.CheckList(bg, block, "/nonexistent", nil); err == nil {
		t.Error("a missing file was accepted")
	}
}

// A million rejected lines make tens of megabytes of output; the counts at its end must survive.
func TestCheckListFlood(t *testing.T) {
	t.Parallel()
	_, u, block, _ := twoLists(t)
	lines := 200_000
	if os.Getenv("GRAVITY_LARGE") != "" {
		lines = 3_000_000
	}
	file := listFile(t, strings.Repeat("!!bad!! x_!\n", lines)+strings.Repeat("$\n", lines)+"end.example\n")
	c, err := u.CheckList(bg, block, file, nil)
	if err != nil || c.Exact != 1 || c.Invalid == 0 {
		t.Fatalf("CheckList = %+v, %v", c, err)
	}
	t.Logf("%d rejected entries", c.Invalid)
}

// TestOversizedListFailsOnlyThatList (R13).
func TestOversizedListFailsOnlyThatList(t *testing.T) {
	_, u, block, allow := twoLists(t)
	oldDB, oldNames := maxDatabase, maxNames
	defer func() { maxDatabase, maxNames = oldDB, oldNames }()
	info, _ := os.Stat(u.db.tempPath())
	maxDatabase, maxNames = 2*info.Size()+4000, 100

	var long, many strings.Builder
	for i := range 200 {
		fmt.Fprintf(&long, "%060d.example\n", i)
		fmt.Fprintf(&many, "a%d.io\n", i)
	}
	if _, err := u.CheckList(bg, block, listFile(t, long.String()), nil); !errors.Is(err, ErrTooManyNames) {
		t.Errorf("200 names with a limit of 100: %v", err)
	}
	maxNames = MaxNames
	if _, err := u.CheckList(bg, block, listFile(t, long.String()), nil); !errors.Is(err, ErrDatabaseTooLarge) {
		t.Errorf("large list: %v, want ErrDatabaseTooLarge", err)
	}
	if _, err := u.CheckList(bg, allow, listFile(t, "small.example\n"), nil); err != nil {
		t.Errorf("the next list failed too: %v", err)
	}
}

// TestEstimate (R13). The numbers are written out, so that a change of the formula shows.
func TestEstimate(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		size        int64
		wide, names int
		want        int64
	}{
		{1000, 0, 0, 0},
		{1000, 0, 10, 2 * (1000 + 400)},
		// Punycode is longer than what the file holds.
		{1000, 3, 10, 2 * (1000 + 783 + 400)},
		// No name is longer than the parser takes: padding costs nothing.
		{1 << 30, 0, 10, 2 * (2610 + 400)},
		{1 << 30, 1 << 30, math.MaxInt, MaxEstimate},
	} {
		if got := Estimate(c.size, c.wide, c.names); got != c.want {
			t.Errorf("Estimate(%d, %d, %d) = %d, want %d", c.size, c.wide, c.names, got, c.want)
		}
	}
}

func TestFileEstimate(t *testing.T) {
	t.Parallel()
	// Two words outside ASCII, one of them in a comment; the long line is one word.
	content := "a.example ü.example\r\n# é\n" + strings.Repeat("z", 100_000) + "\n"
	file := listFile(t, content)
	if got, err := FileEstimate(file, 1000); err != nil || got != Estimate(int64(len(content)), 2, 1000) {
		t.Errorf("FileEstimate = %d, %v", got, err)
	}
	// A directory opens and cannot be read.
	dir := t.TempDir()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := FileEstimate(dir, 1000); err != nil || got != Estimate(info.Size(), 1000, 1000) {
		t.Errorf("unreadable: %d, %v", got, err)
	}
	if got, err := FileEstimate(file+".none", 1000); err == nil || got != 0 {
		t.Errorf("missing: %d, %v", got, err)
	}
}

// TestFits (R13): the size limit and the space rules, with the numbers written out.
func TestFits(t *testing.T) {
	t.Parallel()
	const g, m, r = 1 << 30, 1 << 20, int64(Reserve)
	const lots = 1 << 60
	d := newDB(t, t.TempDir())
	copied := func() *Fresh { return nil }
	fresh := func(reserved, replaced int64) *Fresh { return &Fresh{Reserved: reserved, Replaced: replaced} }
	for name, c := range map[string]struct {
		v        volume
		estimate int64
		names    int
		fresh    *Fresh
		want     error
	}{
		"at the size limit":             {volume{free: lots, database: g / 4}, g / 2, 1, copied(), nil},
		"over it":                       {volume{free: lots, database: g / 4}, g/2 + 1, 1, copied(), ErrDatabaseTooLarge},
		"over it with the reservation":  {volume{free: lots, database: g / 4}, g / 4, 1, fresh(g/4+1, 0), ErrDatabaseTooLarge},
		"most names":                    {volume{free: lots}, 0, MaxNames, copied(), nil},
		"too many names":                {volume{free: lots}, 0, MaxNames + 1, copied(), ErrTooManyNames},
		"copy: twice the database, 3/2": {volume{free: r + 26*m, database: 10 * m}, 4 * m, 1, copied(), nil},
		"copy: one byte short":          {volume{free: r + 26*m - 1, database: 10 * m}, 4 * m, 1, copied(), ErrNoSpace},
		// This run takes 29 MiB; the next starts 16 MiB down, 21 up, and takes 39 and ten backups.
		"new: next run fits":     {volume{free: r + 44*m, database: 10 * m, live: 20 * m, backup: m}, 4 * m, 1, fresh(2*m, m), nil},
		"new: next run is short": {volume{free: r + 44*m - 1, database: 10 * m, live: 20 * m, backup: m}, 4 * m, 1, fresh(2*m, m), ErrNoSpace},
		"new: this run fits":     {volume{free: r + 29*m, database: 10 * m, live: 35 * m, backup: m}, 4 * m, 1, fresh(2*m, m), nil},
		"new: this run is short": {volume{free: r + 29*m - 1, database: 10 * m, live: 35 * m, backup: m}, 4 * m, 1, fresh(2*m, m), ErrNoSpace},
		"copy: no next-run rule": {volume{free: r + 26*m, database: 10 * m, backup: m}, 4 * m, 1, copied(), nil},
	} {
		if err := d.fits(c.v, c.estimate, c.names, c.fresh); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	d.maxDatabase = 100
	if err := d.fits(volume{free: lots}, 101, 1, nil); !errors.Is(err, ErrDatabaseTooLarge) {
		t.Errorf("over a configured limit: %v", err)
	}
}

// TestReserve (R13): 100 MiB, plus twice the temporary database before indexing.
func TestReserve(t *testing.T) {
	t.Parallel()
	d, u, block, _ := twoLists(t)
	free := uint64(Reserve)
	d.free = func(string) (uint64, error) { return free, nil }
	if err := d.CheckSpace(0); err != nil {
		t.Errorf("at the reserve: %v", err)
	}
	info, _ := os.Stat(d.tempPath())
	free = Reserve + 2*uint64(info.Size()) - 1
	if err := u.Finish(bg); !errors.Is(err, ErrNoSpace) {
		t.Errorf("Finish without room to index: %v", err)
	}
	free = Reserve - 1
	if _, err := u.Parse(bg, block, listFile(t, "a.example\n"), StatusUpdated, false); !errors.Is(err, ErrNoSpace) {
		t.Errorf("Parse below the reserve: %v", err)
	}
}

// TestCreateOnSmallVolume (R13, R20): creating is exempt from the reserve.
func TestCreateOnSmallVolume(t *testing.T) {
	t.Parallel()
	dir := os.Getenv("GRAVITY_SMALL_DIR") // a real 16 MB filesystem, where one can be mounted
	if dir == "" {
		dir = t.TempDir()
	}
	d := newDB(t, dir)
	if os.Getenv("GRAVITY_SMALL_DIR") == "" {
		d.free = func(string) (uint64, error) { return 16 << 20, nil }
	}
	if err := d.CheckSpace(0); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("the volume is not small: %v", err)
	}
	if created, err := d.Create(bg, lockDB(t, d)); !created || err != nil {
		t.Fatalf("Create = %v, %v", created, err)
	}
}

// uncosted is counts without the estimate, which has a test of its own.
func uncosted(c Counts) Counts {
	c.Estimate = 0
	return c
}
