package gravdb

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

const created = "SELECT value FROM info WHERE property = 'version'; SELECT address, comment FROM adlist; PRAGMA integrity_check;"

const complete = "21\nhttps://raw.githubusercontent.com/StevenBlack/hosts/master/hosts|Added during install\nok"

func TestCreate(t *testing.T) {
	t.Parallel()
	d := newDB(t, t.TempDir())
	lock := lockDB(t, d)
	if made, err := d.Create(bg, lock); !made || err != nil {
		t.Fatalf("Create = %v, %v", made, err)
	}
	if got := mustSQL(t, d.Path(), created); got != complete {
		t.Errorf("new database:\n%s", got)
	}
	if info, _ := os.Stat(d.Path()); info.Mode().Perm() != 0o664 {
		t.Errorf("mode of a new database %v, want 0664", info.Mode().Perm())
	}
	before := readFile(t, d.Path())
	if made, err := d.Create(bg, lock); made || err != nil || readFile(t, d.Path()) != before {
		t.Errorf("an existing database was touched: %v, %v", made, err)
	}
}

// TestModeIsKept: the new database has the mode of the one it replaces.
func TestModeIsKept(t *testing.T) {
	t.Parallel()
	d := newDB(t, userDir(t))
	if err := os.Chmod(d.Path(), 0o660); err != nil {
		t.Fatal(err)
	}
	mustUpdate(t, d)
	if info, _ := os.Stat(d.Path()); info.Mode().Perm() != 0o660 {
		t.Errorf("mode %v, want 0660", info.Mode().Perm())
	}
}

// TestOwnedByDirectoryOwnerWhenRoot: "docker exec -u 0 ... pihole -g" must not leave files FTL cannot write. The
// build runs its tests as root.
func TestOwnedByDirectoryOwnerWhenRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("this test needs root, as the image build has")
	}
	const uid, gid = 1234, 2345
	owned := func(t *testing.T, paths ...string) {
		t.Helper()
		for _, path := range paths {
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if st := info.Sys().(*syscall.Stat_t); st.Uid != uid || st.Gid != gid {
				t.Errorf("%s belongs to %d:%d, not to the directory's owner", filepath.Base(path), st.Uid, st.Gid)
			}
		}
	}
	mine := func(t *testing.T) *DB {
		t.Helper()
		d := newDB(t, t.TempDir())
		if err := os.Chown(d.dir, uid, gid); err != nil {
			t.Fatal(err)
		}
		return d
	}
	t.Run("new and updated", func(t *testing.T) {
		d := mine(t)
		lock := lockDB(t, d)
		if _, err := d.Create(bg, lock); err != nil {
			t.Fatal(err)
		}
		owned(t, d.Path(), d.path("gravity.lock"), d.tmpDir)
		if _, _, err := updateLocked(d, lock, listContent); err != nil {
			t.Fatal(err)
		}
		owned(t, d.Path(), d.backupDir(), d.backupPath(1))
	})
	t.Run("root-owned database", func(t *testing.T) {
		d := mine(t)
		mustSQL(t, d.Path(), script(t, "gravity.db.sql"))
		mustUpdate(t, d)
		owned(t, d.Path())
	})
	t.Run("damaged copy", func(t *testing.T) {
		old := link
		link = func(string, string) error { return syscall.EPERM }
		defer func() { link = old }()
		d := mine(t)
		writeFile(t, d.Path(), "damaged")
		if err := d.keepDamaged(); err != nil {
			t.Fatal(err)
		}
		owned(t, d.path("gravity.db.damaged"))
	})
}

// killEachStep runs a helper again and again, killing it (or a child) at the n-th call of one kind of system call,
// until a run gets through untouched.
func killEachStep(t *testing.T, mode, syscalls string, setup func() string, check func(dir string, n int)) {
	t.Helper()
	// TestKillEachChild covers the children one by one, so the normal suite thins the many writes of a whole run.
	stride := 1
	if mode == "run" && !allKills && strings.HasPrefix(syscalls, "pwrite64") {
		stride = 4
	}
	for n := 1; ; n += stride {
		if n > 400 {
			t.Fatal("no end of kill points")
		}
		dir := setup()
		cmd := helperCommand(mode, dir, straceBinary, "-f", "-o", os.DevNull, "-e", "trace="+syscalls,
			"-e", "inject="+syscalls+":signal=KILL:when="+itoa(n))
		ok, out := traced(t, cmd)
		if ok {
			if n == 1 {
				t.Fatalf("%s: nothing was killed", syscalls)
			}
			t.Logf("%s: killed up to number %d, every %d", syscalls, n-stride, stride)
			return
		}
		check(dir, n)
		if t.Failed() {
			t.Fatalf("at %s number %d, output: %s", syscalls, n, out)
		}
		_ = os.RemoveAll(dir)
	}
}

// killSets are the system calls through which a run changes the disk. The names that begin with "?" do not exist on
// every architecture.
var killSets = []string{
	"pwrite64,pwritev2", "fsync,fdatasync", "?rename,?renameat,?renameat2", "?unlink,unlinkat", "?link,linkat",
}

// TestCreateIsAtomic (R20): gravity.db is either absent or whole, wherever the creation dies.
func TestCreateIsAtomic(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	betweenSchemaAndRow := false
	for _, set := range []string{"pwrite64,pwritev2", "fsync,fdatasync", "?rename,?renameat,?renameat2"} {
		killEachStep(t, "create", set, func() string {
			dir, _ := os.MkdirTemp(base, "c")
			return dir
		}, func(dir string, n int) {
			d := newDB(t, dir)
			if rows, _ := trySQL(copyOf(t, d.tempPath()), "SELECT count(*) FROM adlist;"); rows == "0" {
				betweenSchemaAndRow = true
			}
			if present(d.Path()) {
				if got, _ := trySQL(d.Path(), created); got != complete {
					t.Errorf("a half-made gravity.db is visible: %s", got)
				}
			}
			if _, err := d.Create(bg, lockDB(t, d)); err != nil {
				t.Errorf("the next run cannot create: %v", err)
			} else if got := mustSQL(t, d.Path(), created); got != complete {
				t.Errorf("after the next run:\n%s", got)
			}
		})
	}
	if !betweenSchemaAndRow {
		t.Error("no kill landed between the schema and the list row")
	}
}

// copyOf lets a test look at a database, and its journal, without recovering the original.
func copyOf(t *testing.T, path string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "gravity.db_temp")
	for _, suffix := range []string{"", "-journal"} {
		if b, err := os.ReadFile(path + suffix); err == nil {
			writeFile(t, dst+suffix, string(b))
		}
	}
	return dst
}

// TestCreateRace (R20): the lock lets exactly one of several creators work.
func TestCreateRace(t *testing.T) {
	t.Parallel()
	d := newDB(t, t.TempDir())
	var wg sync.WaitGroup
	var mu sync.Mutex
	made := 0
	for range 6 {
		wg.Go(func() {
			lock, err := d.Lock()
			if errors.Is(err, ErrBusy) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			defer lock.Close()
			ok, err := d.Create(bg, lock)
			if err != nil {
				t.Error(err)
			}
			if ok {
				mu.Lock()
				made++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if made != 1 {
		t.Errorf("%d creators succeeded, want 1", made)
	}
	if got := mustSQL(t, d.Path(), created); got != complete {
		t.Errorf("after the race:\n%s", got)
	}
}

// hotJournal leaves in dst the journal of a transaction that was caught with pages already written.
func hotJournal(t *testing.T, dst string) {
	t.Helper()
	db := filepath.Join(t.TempDir(), "other.db")
	mustSQL(t, db, script(t, "gravity.db.sql"))
	mustSQL(t, db, `WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<3000)
		INSERT INTO domainlist (type, domain) SELECT 1, 'd'||i||'.example' FROM c;`)
	release := holdLock(t, db, "PRAGMA cache_size=5;\nBEGIN IMMEDIATE;\nUPDATE domainlist SET comment='zzzzzzzzzzzzzzzz';")
	copyTo(t, db+"-journal", dst)
	release()
}

// TestCreateBesideStaleJournal (R20): a journal left by a deleted database must not be played into the new one.
func TestCreateBesideStaleJournal(t *testing.T) {
	t.Parallel()
	d := newDB(t, t.TempDir())
	hotJournal(t, d.Path()+"-journal")
	journal := readFile(t, d.Path()+"-journal")
	writeFile(t, d.Path()+"-wal", "old wal")
	if _, err := d.Create(bg, lockDB(t, d)); err != nil {
		t.Fatal(err)
	}
	if got, _ := trySQL(d.Path(), created); got != complete {
		t.Errorf("the old journal reached the new database:\n%.300s", got)
	}
	kept, _ := filepath.Glob(d.Path() + ".orphan-*-journal")
	if len(kept) != 1 || readFile(t, kept[0]) != journal {
		t.Errorf("the journal was not set aside unchanged: %v", kept)
	}
	if wal, _ := filepath.Glob(d.Path() + ".orphan-*-wal"); len(wal) != 1 {
		t.Errorf("the write-ahead log was not set aside: %v", wal)
	}
}
