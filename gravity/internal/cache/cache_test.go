package cache

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

const addressA = "https://lists.example/a.txt"

func open(t *testing.T) *Cache {
	c, err := Open(filepath.Join(t.TempDir(), "listsCache"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func put(t *testing.T, c *Cache, name, data string) string {
	t.Helper()
	p := filepath.Join(c.dir, name)
	if err := os.WriteFile(p, []byte(data), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

func store(t *testing.T, c *Cache, id int64, address, data string) {
	t.Helper()
	f, err := c.NewTemp(id)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(data)
	f.Close()
	if err := c.Store(id, address, f.Name(), `"v1"`, "then", 7); err != nil {
		t.Fatal(err)
	}
}

func files(t *testing.T, c *Cache) []string {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func read(t *testing.T, path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func wantNoCopy(t *testing.T, c *Cache, id int64, address, why string) {
	t.Helper()
	if e, err := c.Load(id, address); !errors.Is(err, ErrNoCopy) {
		t.Errorf("%s: got %q %v, want no copy", why, e.Path, err)
	}
}

func TestStoreAndLoad(t *testing.T) {
	c := open(t)
	wantNoCopy(t, c, 1, addressA, "empty cache")
	store(t, c, 1, addressA, "a.example\n")
	e, err := c.Load(1, addressA)
	if err != nil || e.Imported || read(t, e.Path) != "a.example\n" || filepath.Base(e.Path) != "list.1.domains" {
		t.Fatalf("%+v %v", e, err)
	}
	if etag, lm := e.Validators(false); etag != `"v1"` || lm != "then" {
		t.Errorf("validators %q %q", etag, lm)
	}
	if got := files(t, c); !slices.Equal(got, []string{"list.1.domains", "list.1.json"}) {
		t.Errorf("files %v", got)
	}
	info, _ := os.Stat(e.Path)
	if info.Mode().Perm()&0o007 != 0 {
		t.Errorf("mode %v", info.Mode())
	}
	store(t, c, 1, addressA, "b.example\n")
	if e, _ := c.Load(1, addressA); read(t, e.Path) != "b.example\n" {
		t.Error("the copy was not replaced")
	}
}

func TestStoreWritesBothFilesBeforeRenaming(t *testing.T) {
	for _, failing := range []int{1, 2} {
		c := open(t)
		store(t, c, 1, addressA, "old.example\n")
		f, _ := c.NewTemp(1)
		f.WriteString("new.example\n")
		f.Close()
		calls := 0
		c.sync = func(*os.File) error {
			if calls++; calls == failing {
				return syscall.EIO
			}
			return nil
		}
		if err := c.Store(1, addressA, f.Name(), "", "", 7); !errors.Is(err, syscall.EIO) {
			t.Fatalf("sync %d failing: %v", failing, err)
		}
		if e, err := c.Load(1, addressA); err != nil || read(t, e.Path) != "old.example\n" {
			t.Errorf("sync %d failing lost the old copy: something was renamed before both files were on disk (%v)", failing, err)
		}
		os.Remove(f.Name())
		if got := files(t, c); !slices.Equal(got, []string{"list.1.domains", "list.1.json"}) {
			t.Errorf("sync %d failing left %v", failing, got)
		}
	}
}

func TestStoreSucceedsWhenUpstreamsFileStays(t *testing.T) {
	c := open(t)
	put(t, c, "list.1.lists.example.domains", "old.example\n")
	c.unlink = func(path string) error { return &os.PathError{Op: "remove", Path: path, Err: syscall.EPERM} }
	f, _ := c.NewTemp(1)
	f.WriteString("new.example\n")
	f.Close()
	if err := c.Store(1, addressA, f.Name(), "", "", 7); err != nil {
		t.Errorf("the list was stored, yet failing to remove upstream's file reported: %v", err)
	}
	if e, err := c.Load(1, addressA); err != nil || e.Imported || read(t, e.Path) != "new.example\n" {
		t.Errorf("%+v %v", e, err)
	}
}

func TestForceKeepsCopy(t *testing.T) {
	c := open(t)
	store(t, c, 1, addressA, "a.example\n")
	e, err := c.Load(1, addressA)
	if err != nil {
		t.Fatal(err)
	}
	if etag, lm := e.Validators(true); etag != "" || lm != "" {
		t.Errorf("force sends %q %q", etag, lm)
	}
	if read(t, e.Path) != "a.example\n" {
		t.Error("force lost the fallback copy")
	}
}

func TestReusedIdDoesNotServeOldList(t *testing.T) {
	c := open(t)
	store(t, c, 5, addressA, "a.example\n")
	wantNoCopy(t, c, 5, "https://lists.example/b.txt", "the id now belongs to another address: the address hash was not checked")
	wantNoCopy(t, c, 5, addressA+" ", "a different address string")
	wantNoCopy(t, c, 6, addressA, "another id")
}

func TestDamagedCopyRefused(t *testing.T) {
	for why, damage := range map[string]func(c *Cache){
		"content changed":   func(c *Cache) { put(t, c, "list.1.domains", "evil.example\n") },
		"content truncated": func(c *Cache) { put(t, c, "list.1.domains", "") },
		"content missing":   func(c *Cache) { os.Remove(c.contentPath(1)) },
		"metadata missing":  func(c *Cache) { os.Remove(c.metaPath(1)) },
		"metadata garbage":  func(c *Cache) { put(t, c, "list.1.json", "{") },
		"metadata huge":     func(c *Cache) { put(t, c, "list.1.json", strings.Repeat(" ", maxMeta)+read(t, c.metaPath(1))) },
		"content is a link": func(c *Cache) {
			real := put(t, c, "elsewhere", "a.example\n")
			os.Remove(c.contentPath(1))
			os.Symlink(real, c.contentPath(1))
		},
		"metadata is a link": func(c *Cache) {
			os.Rename(c.metaPath(1), filepath.Join(c.dir, "elsewhere"))
			os.Symlink("elsewhere", c.metaPath(1))
		},
		"content is a FIFO": func(c *Cache) {
			os.Remove(c.contentPath(1))
			if err := syscall.Mkfifo(c.contentPath(1), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"content is a directory": func(c *Cache) { os.Remove(c.contentPath(1)); os.Mkdir(c.contentPath(1), 0o700) },
	} {
		c := open(t)
		store(t, c, 1, addressA, "a.example\n")
		damage(c)
		wantNoCopy(t, c, 1, addressA, why)
	}
}

func TestStoreRefusesLinks(t *testing.T) {
	c := open(t)
	real := put(t, c, "elsewhere", "secret")
	link := filepath.Join(c.dir, "link")
	os.Symlink(real, link)
	if err := c.Store(1, addressA, link, "", "", 7); err == nil {
		t.Error("stored through a symbolic link")
	}
}

func TestIDRange(t *testing.T) {
	c := open(t)
	for _, id := range []int64{0, -1, 1 << 31, 4294967297} {
		if _, err := c.Load(id, addressA); err == nil {
			t.Errorf("Load(%d)", id)
		}
		if f, err := c.NewTemp(id); err == nil {
			t.Errorf("NewTemp(%d) made %s", id, f.Name())
		}
		if err := c.Store(id, addressA, "x", "", "", 7); !errors.Is(err, errID) {
			t.Errorf("Store(%d): %v", id, err)
		}
	}
	store(t, c, 2147483647, addressA, "a\n")
}

func TestUpstreamHost(t *testing.T) {
	for address, want := range map[string]string{
		"https://lists.example/a":            "lists.example",
		"https://lists.example":              "lists.example",
		"https://lists.example:8443/a":       "lists.example",
		"https://lists.example?x=1":          "lists.example",
		"https://lists.example#x":            "lists.example",
		"https://user:pass@lists.example/a":  "lists.example",
		"https://a@b@lists.example/":         "b@lists.example",
		"https://lists.example/path@other":   "lists.example",
		"https://lists.example?mail=a@b.com": "lists.example",
		"HTTPS://Lists.Example/a":            "Lists.Example",
		"lists.example/a":                    "lists.example",
		"file:///etc/list":                   "local",
		"https://[::1]/a":                    "[",
		"":                                   "local",
	} {
		if got := upstreamHost(address); got != want {
			t.Errorf("upstreamHost(%q) = %q, want %q", address, got, want)
		}
	}
}

func TestUpstreamCacheImported(t *testing.T) {
	c := open(t)
	const address = "https://user:pw@lists.example:8443/a.txt?x"
	put(t, c, "list.3.lists.example.domains", "old.example\n")
	put(t, c, "list.3.lists.example.domains.etag", `"up"`)
	put(t, c, "list.3.lists.example.domains.sha1", "x")
	put(t, c, "list.3.former.example.domains", "stale.example\n")
	put(t, c, "list.30.lists.example.domains", "other.example\n")

	e, err := c.Load(3, address)
	if err != nil || !e.Imported || read(t, e.Path) != "old.example\n" {
		t.Fatalf("upstream's file was not accepted: %+v %v", e, err)
	}
	if etag, lm := e.Validators(false); etag != "" || lm != "" {
		t.Errorf("an imported copy must not be conditional: %q %q", etag, lm)
	}
	wantNoCopy(t, c, 3, "https://other.example/a.txt", "another host")
	wantNoCopy(t, c, 4, address, "another id")

	store(t, c, 3, address, "new.example\n")
	want := []string{"list.3.domains", "list.3.json", "list.30.lists.example.domains"}
	if got := files(t, c); !slices.Equal(got, want) {
		t.Errorf("after the first good download: %v, want %v", got, want)
	}
	if e, err := c.Load(3, address); err != nil || e.Imported || read(t, e.Path) != "new.example\n" {
		t.Errorf("%+v %v", e, err)
	}
}

func TestOwnCopyPreferredAndImportWhenItDoesNotMatch(t *testing.T) {
	c := open(t)
	store(t, c, 3, addressA, "mine.example\n")
	put(t, c, "list.3.lists.example.domains", "theirs.example\n")
	if e, _ := c.Load(3, addressA); e.Imported {
		t.Error("upstream's file was preferred to our copy")
	}
	put(t, c, "list.3.other.example.domains", "other.example\n")
	if e, err := c.Load(3, "https://other.example/"); err != nil || !e.Imported {
		t.Errorf("a settings import that brings files back: %+v %v", e, err)
	}
}

func TestImportNeverLeavesTheDirectory(t *testing.T) {
	c := open(t)
	put(t, c, "list.1.a_b.domains", "x\n")
	for _, address := range []string{"https://../", "https://..%2f/", `https://a\..\b/`, "https://a_b/", "https://a b/", "https://\x00/", "https://é/"} {
		name, ok := upstreamName(1, address)
		if ok && !safeHost.MatchString(upstreamHost(address)) {
			t.Errorf("%q gave %q", address, name)
		}
		if strings.ContainsAny(name, `/\_ `) {
			t.Errorf("%q gave %q", address, name)
		}
	}
	wantNoCopy(t, c, 1, "https://a_b/", "a host outside [A-Za-z0-9.-]")
}

func TestImportRefusesLink(t *testing.T) {
	c := open(t)
	real := put(t, c, "elsewhere", "secret\n")
	os.Symlink(real, filepath.Join(c.dir, "list.1.lists.example.domains"))
	wantNoCopy(t, c, 1, addressA, "symbolic link")
}

func TestPruneAndRemoveUnfinished(t *testing.T) {
	c := open(t)
	store(t, c, 1, addressA, "a\n")
	store(t, c, 2, addressA, "b\n")
	for _, n := range []string{
		"list.3.lists.example.domains", "list.3.lists.example.domains.etag", "list.3.lists.example.domains.sha1",
		"list.3.former.example.domains", "list.4.gone.example.domains", "list.4.gone.example.domains.sha1",
		"notes.txt", "list.x.domains",
	} {
		put(t, c, n, "x")
	}
	f, _ := c.NewTemp(1)
	f.Close()
	if err := c.RemoveUnfinished(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f.Name()); !errors.Is(err, os.ErrNotExist) {
		t.Error("the unfinished file is still there")
	}
	if n := len(files(t, c)); n != 12 {
		t.Errorf("RemoveUnfinished removed more than unfinished files: %v", files(t, c))
	}
	f, _ = c.NewTemp(1)
	f.Close()
	os.Mkdir(filepath.Join(c.dir, "list.9.domains"), 0o700)
	if err := c.Prune(map[int64]string{1: addressA, 3: "https://lists.example/c"}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"list.1.domains", "list.1.json",
		"list.3.lists.example.domains", "list.3.lists.example.domains.etag", "list.3.lists.example.domains.sha1",
		"list.9.domains", "list.x.domains", "notes.txt",
	}
	if got := files(t, c); !slices.Equal(got, want) {
		t.Errorf("after Prune: %v, want %v", got, want)
	}
}

func FuzzUpstreamName(f *testing.F) {
	for _, s := range []string{addressA, "https://../../x", "file:///etc/passwd", "a@/b", "https://u:p@h:1/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, address string) {
		name, ok := upstreamName(7, address)
		if !ok {
			return
		}
		host := strings.TrimSuffix(strings.TrimPrefix(name, "list.7."), ".domains")
		if filepath.Base(name) != name || !safeHost.MatchString(host) {
			t.Fatalf("%q gave %q", address, name)
		}
	})
}

// The count recorded with a copy comes back with it, and a damaged one costs the count only, not the copy.
func TestRecordedNameCount(t *testing.T) {
	c, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := func() {
		f, err := c.NewTemp(1)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("a.example\n")
		f.Close()
		if err := c.Store(1, addressA, f.Name(), "", "", 7); err != nil {
			t.Fatal(err)
		}
	}
	store()
	if e, err := c.Load(1, addressA); err != nil || !e.Counted || e.Names != 7 {
		t.Fatalf("%+v, %v", e, err)
	}
	for _, damaged := range []string{`"seven"`, `-1`, `1e99`, `7.5`, `{}`, `null`} {
		store()
		meta, err := os.ReadFile(c.metaPath(1))
		if err != nil {
			t.Fatal(err)
		}
		changed := strings.Replace(string(meta), `"names":7`, `"names":`+damaged, 1)
		if changed == string(meta) {
			t.Fatalf("no count in %s", meta)
		}
		if err := os.Chmod(c.metaPath(1), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(c.metaPath(1), []byte(changed), 0o600); err != nil {
			t.Fatal(err)
		}
		if e, err := c.Load(1, addressA); err != nil || e.Counted {
			t.Errorf("count %s: %+v, %v", damaged, e, err)
		}
	}
}
