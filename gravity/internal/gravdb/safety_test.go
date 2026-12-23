package gravdb

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// --- reads and special files -------------------------------------------------

// returns runs what and fails if it has not come back in time.
func returns(t *testing.T, what func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); what() }()
	select {
	case <-done:
	case <-time.After(40 * time.Second):
		t.Fatal("it hangs")
	}
}

// Every read of the live file is limited, each made to hang in turn.
func TestLiveReadsAreLimited(t *testing.T) {
	t.Parallel()
	reads := map[string]struct {
		sql  string
		read func(u *Update) error
	}{
		"schema version": {versionQuery, func(u *Update) error {
			_, err := u.db.version(bg, u.lock, u.db.Path())
			return err
		}},
		"version present": {"name = 'info'", func(u *Update) error {
			_, err := u.hasVersion(bg, u.db.Path())
			return err
		}},
		"table count": {tableCount, func(u *Update) error {
			_, _, err := u.liveIsBare(bg)
			return err
		}},
		// guardBlocking takes a failed read as "has domains".
		"anything blocked": {anyBlocked, func(u *Update) error {
			err := u.guardBlocking(bg)
			if errors.Is(err, ErrWouldEmptyBlocking) {
				return context.DeadlineExceeded
			}
			return err
		}},
	}
	for name, r := range reads {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := newDB(t, userDir(t))
			u := built(t, d)
			d.limits.long = 3 * time.Second
			fake(t, d, "hang:"+r.sql)
			returns(t, func() {
				if err := r.read(u); !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("err = %v, want the limit", err)
				}
			})
		})
	}
}

// Anything but a file in place of the journal is refused before SQLite opens it: a pipe would hang it.
func TestJournalThatIsNoFileIsRefused(t *testing.T) {
	t.Parallel()
	for name, plant := range map[string]func(path string) error{
		"pipe":      func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"directory": func(p string) error { return os.Mkdir(p, 0o700) },
		"link":      func(p string) error { return os.Symlink(os.Args[0], p) },
		"device":    func(p string) error { return syscall.Mknod(p, syscall.S_IFCHR|0o600, 1<<8|3) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := newDB(t, userDir(t))
			if err := plant(d.Path() + "-journal"); err != nil {
				t.Fatal(err)
			}
			lock := lockDB(t, d)
			ctx, cancel := context.WithTimeout(bg, 20*time.Second)
			defer cancel()
			_, err := d.Recover(ctx, lock)
			if err == nil || !strings.Contains(err.Error(), "gravity.db-journal is not a regular file") {
				t.Errorf("Recover = %v, want the journal refused at once", err)
			}
		})
	}
}

// The flush, the comparison and the mode change neither wait on a pipe nor take it, or a link, for a file.
func TestSpecialFilesAreNotTaken(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	empty := writeFile(t, filepath.Join(dir, "empty"), "")
	same := writeFile(t, filepath.Join(dir, "same"), "content")
	other := writeFile(t, filepath.Join(dir, "other"), "content")
	pipe, link := filepath.Join(dir, "pipe"), filepath.Join(dir, "link")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(same, link); err != nil {
		t.Fatal(err)
	}
	t.Run("flush", func(t *testing.T) {
		returns(t, func() { _ = syncPath(pipe) })
	})
	t.Run("compare", func(t *testing.T) {
		returns(t, func() {
			if !sameContent(same, other) {
				t.Error("two equal files differ")
			}
			if sameContent(empty, pipe) || sameContent(pipe, empty) {
				t.Error("a pipe was taken for an empty file")
			}
			if sameContent(link, other) || sameContent(other, link) {
				t.Error("a link was followed")
			}
		})
	})
	t.Run("mode", func(t *testing.T) {
		returns(t, func() {
			if err := setMode(pipe, 0o664); err == nil {
				t.Error("the mode of a pipe was set")
			}
		})
		if info, _ := os.Lstat(pipe); info.Mode().Perm() != 0o600 {
			t.Errorf("the pipe has mode %v", info.Mode().Perm())
		}
	})
}

// --- what becomes of backups and of the replaced file -------------------------

const precious = "SELECT count(*) FROM domainlist WHERE domain = 'precious.example';"

func preciousBackup(t *testing.T, dir string, n int) string {
	t.Helper()
	return oneBackup(t, dir, n, "INSERT INTO domainlist (type, domain) VALUES (1, 'precious.example');")
}

// A backup that was passed over survives all later runs, whether the run went on from another one or from none.
func TestSkippedBackupLeavesTheRotation(t *testing.T) {
	t.Parallel()
	newer := func(t *testing.T, path string) {
		mustSQL(t, path, "UPDATE info SET value = '22' WHERE property = 'version';")
	}
	versionless := func(t *testing.T, path string) { mustSQL(t, path, "DELETE FROM info WHERE property = 'version';") }
	for name, c := range map[string]struct {
		spoil   func(*testing.T, string)
		another bool
		why     string
	}{
		"restored from an older one": {newer, true, "newer than"},
		"recreated":                  {versionless, false, "it records no schema version"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			c.spoil(t, preciousBackup(t, dir, 1))
			if c.another {
				oneBackup(t, dir, 2, userData)
			}
			d := newDB(t, dir)
			writeFile(t, d.Path(), "")
			u := mustUpdate(t, d)
			if len(u.Skipped) != 1 || u.Skipped[0].Kept != d.skippedPath(1) {
				t.Fatalf("Skipped = %+v, want it named", u.Skipped)
			}
			if msg := u.Skipped[0].Err.Error(); !strings.Contains(msg, c.why) || strings.Contains(msg, "integrity") {
				t.Errorf("reason %q", msg)
			}
			for range backupCount + 1 {
				mustUpdate(t, d)
			}
			if got := mustSQL(t, d.skippedPath(1), precious); got != "1" {
				t.Error("the passed-over backup was lost")
			}
		})
	}
}

// Only the newest two are kept, and an empty or damaged-beyond-being-a-file entry is left where it is.
func TestSkippedBackupsAreBounded(t *testing.T) {
	t.Parallel()
	d := newDB(t, t.TempDir())
	if err := os.MkdirAll(d.backupDir(), 0o750); err != nil {
		t.Fatal(err)
	}
	skip := func(contents ...string) *Update {
		u := &Update{db: d}
		for i, c := range contents {
			writeFile(t, d.backupPath(i+1), c)
			u.Skipped = append(u.Skipped, SkippedBackup{Number: i + 1})
		}
		if err := u.keepSkipped(); err != nil {
			t.Fatal(err)
		}
		return u
	}
	kept := func(want ...string) {
		t.Helper()
		var got []string
		paths, _ := filepath.Glob(filepath.Join(d.backupDir(), "gravity.db.skipped.*"))
		for _, p := range paths {
			got = append(got, readFile(t, p))
		}
		if !slices.Equal(got, want) {
			t.Errorf("kept %q, want %q", got, want)
		}
	}
	u := skip("", "a", "b", "c")
	kept("a", "b")
	if u.Skipped[0].Kept != "" || u.Skipped[1].Kept != d.skippedPath(1) || u.Skipped[3].Kept != "" {
		t.Errorf("Skipped = %+v", u.Skipped)
	}
	skip("d")
	kept("d", "a")
	skip("e", "f", "g")
	kept("e", "f")
}

// A restore moves what it passed over only when it swaps: after a run that stops before, the same backups are tried
// again, the newest first.
func TestFailedRunMovesNoBackup(t *testing.T) {
	t.Parallel()
	stops := map[string]func(t *testing.T, d *DB, u *Update){
		"after Build": func(*testing.T, *DB, *Update) {},
		"in Swap": func(t *testing.T, d *DB, u *Update) {
			if err := ingest(u, listContent); err != nil {
				t.Fatal(err)
			}
			if err := u.Finish(bg); err != nil {
				t.Fatal(err)
			}
			d.afterResync = func() { writeFile(t, d.tempPath()+"-journal", "in the way") }
			if _, err := u.Swap(bg); err == nil {
				t.Fatal("the swap went through")
			}
		},
	}
	for name, stop := range stops {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := userDir(t)
			mustSQL(t, preciousBackup(t, dir, 1), "UPDATE info SET value = '22' WHERE property = 'version';")
			oneBackup(t, dir, 2, userData)
			d := newDB(t, dir)
			writeFile(t, d.Path(), "")
			u := built(t, d)
			if len(u.Skipped) != 1 || u.Restored == nil {
				t.Fatalf("Skipped=%+v Restored=%+v", u.Skipped, u.Restored)
			}
			stop(t, d, u)
			if !present(d.backupPath(1)) || present(d.skippedPath(1)) || u.Skipped[0].Kept != "" {
				t.Errorf("a run that failed moved the backup: %+v", u.Skipped)
			}
		})
	}
}

// Whichever rename a run is killed at, the next one still has both backups that are to be kept.
func TestKillBetweenTheMovesLosesNoBackup(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	names := map[int]string{1: "newest.example", 2: "second.example"}
	for n, name := range names {
		b := oneBackup(t, base, n, "INSERT INTO domainlist (type, domain) VALUES (1, '"+name+"');")
		mustSQL(t, b, "DELETE FROM info WHERE property = 'version';")
	}
	d0 := newDB(t, base)
	writeFile(t, d0.skippedPath(1), "kept by an earlier run")
	writeFile(t, d0.Path(), "")
	killEachStep(t, "run", "?rename,?renameat,?renameat2", func() string { return cloneDir(t, base) },
		func(dir string, n int) {
			d := newDB(t, dir)
			mustUpdate(t, d)
			paths, _ := filepath.Glob(filepath.Join(d.backupDir(), "*"))
			for _, name := range names {
				if !slices.ContainsFunc(paths, func(p string) bool {
					got, err := trySQL(p, "SELECT count(*) FROM domainlist WHERE domain = '"+name+"';")
					return err == nil && got == "1"
				}) {
					t.Errorf("%s is gone; left: %v", name, paths)
				}
			}
		})
}

// A damaged backup does not make the newer one behind it expendable.
func TestEverySkippedBackupIsLookedAt(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	damageHeader(t, oneBackup(t, dir, 1, userData))
	mustSQL(t, oneBackup(t, dir, 2, userData), "UPDATE info SET value = '22' WHERE property = 'version';")
	d := newDB(t, dir)
	writeFile(t, d.Path(), "")
	_, u, err := update(d, listContent)
	if !errors.Is(err, ErrNoUsableDatabase) || u.Recreated || !errors.Is(err, ErrNewerSchema) {
		t.Errorf("err=%v Recreated=%v, want backup 2 to stop the run", err, u.Recreated)
	}
	if !present(d.backupPath(1)) || !present(d.backupPath(2)) || present(d.skippedPath(1)) {
		t.Error("a run that stopped moved a backup")
	}
}

// zeroSchema leaves a full database that lists no table: its schema page is emptied.
func zeroSchema(t *testing.T, path string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt([]byte{0x0d, 0, 0, 0, 0, 0, 0, 0}, 100); err != nil {
		t.Fatal(err)
	}
	if got, err := trySQL(path, tableCount); err != nil || got != "0" {
		t.Fatalf("the fixture no longer shows no tables: %q %v", got, err)
	}
}

// Showing no table is not the same as holding none: the integrity check tells them apart.
func TestZeroedSchemaIsNotRecreated(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	live := filepath.Join(dir, "gravity.db")
	zeroSchema(t, live)
	before := readFile(t, live)
	_, u, err := update(newDB(t, dir), listContent)
	if !errors.Is(err, ErrNoUsableDatabase) || u.Recreated || readFile(t, live) != before {
		t.Errorf("err=%v Recreated=%v: a full database was replaced", err, u.Recreated)
	}
}

// The journal of a file that is not kept, empty or not, does not stay beside the restored database.
func TestJournalBesideTablelessLiveAtSwap(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	oneBackup(t, dir, 1, userData)
	d := newDB(t, dir)
	if err := os.Remove(d.Path()); err != nil {
		t.Fatal(err)
	}
	bare["no tables"](t, d.Path())
	u := finished(t, d)
	if u.Restored == nil {
		t.Fatal("the backup was not restored")
	}
	d.afterResync = func() { writeFile(t, d.Path()+"-journal", "late journal") }
	if _, err := u.Swap(bg); err != nil {
		t.Fatal(err)
	}
	kept, _ := filepath.Glob(d.Path() + ".orphan-*-journal")
	if present(d.Path()+"-journal") || len(kept) != 1 {
		t.Errorf("a journal was left beside the restored database, kept aside: %v", kept)
	}
}

// A file that holds nothing does not push out an earlier damaged one; one that only looks so is kept.
func TestTablelessLiveKeepsEarlierDamaged(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		spoil func(*testing.T, string)
		keeps bool
	}{"no tables": {bare["no tables"], true}, "zeroed schema": {zeroSchema, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := userDir(t)
			oneBackup(t, dir, 1, userData)
			d := newDB(t, dir)
			if c.keeps { // made from nothing: userDir left a full database, which the other case zeroes
				if err := os.Remove(d.Path()); err != nil {
					t.Fatal(err)
				}
			}
			c.spoil(t, d.Path())
			writeFile(t, d.path("gravity.db.damaged"), "an earlier damaged database")
			if u := mustUpdate(t, d); u.Restored == nil {
				t.Fatal("the backup was not restored")
			}
			if kept := readFile(t, d.path("gravity.db.damaged")) == "an earlier damaged database"; kept != c.keeps {
				t.Errorf("earlier damaged file kept: %v, want %v", kept, c.keeps)
			}
		})
	}
}

// When it cannot be told whether the file holds anything, neither it nor the earlier damaged one is replaced.
func TestSwapStopsWhenTheOldFileCannotBeRead(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	oneBackup(t, dir, 1, userData)
	d := newDB(t, dir)
	if err := os.Remove(d.Path()); err != nil {
		t.Fatal(err)
	}
	bare["no tables"](t, d.Path())
	writeFile(t, d.path("gravity.db.damaged"), "an earlier damaged database")
	u := built(t, d)
	if u.Restored == nil {
		t.Fatal("the backup was not restored")
	}
	if err := ingest(u, listContent); err != nil {
		t.Fatal(err)
	}
	if err := u.Finish(bg); err != nil {
		t.Fatal(err)
	}
	before := readFile(t, d.Path())
	d.limits.long = 3 * time.Second
	fake(t, d, "hang:"+tableCount)
	_, err := u.Swap(bg)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Swap = %v, want the failed read", err)
	}
	if readFile(t, d.Path()) != before || readFile(t, d.path("gravity.db.damaged")) != "an earlier damaged database" {
		t.Error("a file was replaced")
	}
}

// A file found to hold nothing is replaced without being kept, so a change to it after that stops the swap.
func TestSwapStopsWhenTheEmptyLookingFileChanged(t *testing.T) {
	t.Parallel()
	changes := map[string]func(t *testing.T, path string, before os.FileInfo){
		"size": func(t *testing.T, path string, before os.FileInfo) {
			writeFile(t, path, readFile(t, path)+"more")
			if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
				t.Fatal(err)
			}
		},
		"modification time": func(t *testing.T, path string, before os.FileInfo) {
			later := before.ModTime().Add(time.Second)
			if err := os.Chtimes(path, later, later); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := userDir(t)
			oneBackup(t, dir, 1, userData)
			d := newDB(t, dir)
			if err := os.Remove(d.Path()); err != nil {
				t.Fatal(err)
			}
			bare["no tables"](t, d.Path())
			writeFile(t, d.path("gravity.db.damaged"), "an earlier damaged database")
			u := built(t, d)
			if u.Restored == nil {
				t.Fatal("the backup was not restored")
			}
			if err := ingest(u, listContent); err != nil {
				t.Fatal(err)
			}
			if err := u.Finish(bg); err != nil {
				t.Fatal(err)
			}
			var changed string
			d.afterLock = func() {
				info, err := os.Stat(d.Path())
				if err != nil {
					t.Fatal(err)
				}
				change(t, d.Path(), info)
				changed = readFile(t, d.Path())
			}
			_, err := u.Swap(bg)
			if err == nil || !strings.Contains(err.Error(), "written to during the swap") {
				t.Errorf("Swap = %v, want it stopped", err)
			}
			if changed == "" || readFile(t, d.Path()) != changed || readFile(t, d.path("gravity.db.damaged")) != "an earlier damaged database" {
				t.Error("a file was replaced")
			}
		})
	}
}

// --- a stand-in for pihole-FTL that misbehaves on purpose ---------------------

const fakeName = "ftlfake"

// actAsFake runs the real program, except as the file "how" beside it says: "hang:<text>" never answers a call on the
// live file with that text in its arguments, "link:<target>" puts a link to target where the temporary database was, as
// a process that controls the volume could at any moment.
func actAsFake() {
	if filepath.Base(os.Args[0]) != fakeName {
		return
	}
	dir := filepath.Dir(os.Args[0])
	how, err := os.ReadFile(filepath.Join(dir, "how"))
	real, err2 := os.ReadFile(filepath.Join(dir, "real"))
	if err != nil || err2 != nil {
		fail("the fake is not set up")
	}
	args := strings.Join(os.Args[1:], " ")
	text, hang := strings.CutPrefix(string(how), "hang:")
	if hang && strings.Contains(args, "/gravity.db ") && strings.Contains(args, text) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		<-ctx.Done()
		os.Exit(1)
	}
	cmd := exec.Command(string(real), os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = cmd.Run()
	if target, ok := strings.CutPrefix(string(how), "link:"); ok {
		for _, arg := range os.Args[1:] {
			if filepath.Base(arg) == "gravity.db_temp" {
				_ = os.Remove(arg)
				_ = os.Symlink(target, arg)
			}
		}
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		os.Exit(exit.ExitCode())
	}
	os.Exit(0)
}

func fake(t *testing.T, d *DB, how string) {
	t.Helper()
	ctl := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(ctl, "how"), how)
	writeFile(t, filepath.Join(ctl, "real"), ftlBinary)
	if err := os.Symlink(self, filepath.Join(ctl, fakeName)); err != nil {
		t.Fatal(err)
	}
	d.runner.Binary = filepath.Join(ctl, fakeName)
}

// TestModeDoesNotFollowSymlink (R37): a mode is never set through a link someone put in the volume.
func TestModeDoesNotFollowSymlink(t *testing.T) {
	t.Parallel()
	victim := func(t *testing.T) string {
		path := writeFile(t, filepath.Join(t.TempDir(), "victim"), "not a database")
		if err := os.Chmod(path, 0o400); err != nil {
			t.Fatal(err)
		}
		return path
	}
	untouched := func(t *testing.T, path string, err error) {
		t.Helper()
		info, statErr := os.Stat(path)
		if statErr != nil || info.Mode().Perm() != 0o400 {
			t.Errorf("the file behind the link has mode %v: a link was followed (error: %v)", info.Mode().Perm(), err)
		}
		if err == nil {
			t.Error("a link where the database was made went unnoticed")
		}
	}
	t.Run("set", func(t *testing.T) {
		target, link := victim(t), filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		untouched(t, target, setMode(link, 0o664))
	})
	t.Run("new database", func(t *testing.T) {
		d, target := newDB(t, t.TempDir()), victim(t)
		lock := lockDB(t, d)
		fake(t, d, "link:"+target)
		_, err := d.Create(bg, lock)
		untouched(t, target, err)
	})
	t.Run("copy", func(t *testing.T) {
		d, target := newDB(t, userDir(t)), victim(t)
		u, err := d.Recover(bg, lockDB(t, d))
		if err != nil {
			t.Fatal(err)
		}
		fake(t, d, "link:"+target)
		untouched(t, target, u.Build(bg))
	})
}

// TestLiveIntegrityCheckHasTheLongLimit (R14).
func TestLiveIntegrityCheckHasTheLongLimit(t *testing.T) {
	t.Parallel()
	d := newDB(t, userDir(t))
	d.limits.locked, d.limits.long = time.Hour, 3*time.Second
	u, err := d.Recover(bg, lockDB(t, d))
	if err != nil {
		t.Fatal(err)
	}
	fake(t, d, "hang:integrity_check")
	start := time.Now()
	ctx, cancel := context.WithTimeout(bg, 40*time.Second)
	defer cancel()
	clean, err := u.confirmClean(ctx)
	if !errors.Is(err, context.DeadlineExceeded) || clean || time.Since(start) > 30*time.Second {
		t.Errorf("clean=%v err=%v after %v, want the limit", clean, err, time.Since(start))
	}
}

// --- what may be replaced by a new database (R20) -----------------------------

// bare makes the two kinds of live file that hold nothing.
var bare = map[string]func(*testing.T, string){
	"empty":     func(t *testing.T, path string) { writeFile(t, path, "") },
	"no tables": func(t *testing.T, path string) { mustSQL(t, path, "CREATE TABLE a (b); DROP TABLE a; VACUUM;") },
}

// A backup that was not shown to be damaged stops the run: the runs after a new database would rotate it away.
func TestUnusableBackupStopsRecreate(t *testing.T) {
	t.Parallel()
	backups := map[string]struct {
		spoil func(t *testing.T, dir, backup string)
		check func(error) bool
	}{
		"newer schema": {
			func(t *testing.T, _, backup string) {
				mustSQL(t, backup, "UPDATE info SET value = '22' WHERE property = 'version';")
			},
			func(err error) bool { return errors.Is(err, ErrNewerSchema) },
		},
		"cannot be read": {nil, func(err error) bool { return strings.Contains(err.Error(), "input/output error") }},
	}
	for kind, spoilLive := range bare {
		for why, b := range backups {
			t.Run(kind+", "+why, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				backup := oneBackup(t, dir, 1, "INSERT INTO domainlist (type, domain) VALUES (1, 'precious.example');")
				live := filepath.Join(dir, "gravity.db")
				spoilLive(t, live)
				before, kept := readFile(t, live), ""
				var message string
				if b.spoil != nil {
					b.spoil(t, dir, backup)
					kept = readFile(t, backup)
					_, u, err := update(newDB(t, dir), listContent)
					if !errors.Is(err, ErrNoUsableDatabase) || u == nil || u.Recreated || !b.check(err) {
						t.Fatalf("err=%v update=%+v", err, u)
					}
					message = err.Error()
				} else {
					// The tests run as root, which a mode of 0 does not stop, so the read fails by injection.
					kept = readFile(t, backup)
					ok, out := underStrace(t, dir, backup, "read", "EIO")
					if ok || !b.check(errors.New(out)) {
						t.Fatalf("ok=%v: %s", ok, out)
					}
					message = out
				}
				if !strings.Contains(message, backup) {
					t.Errorf("the backup is not named: %s", message)
				}
				if readFile(t, live) != before || readFile(t, backup) != kept {
					t.Error("the live file or the backup changed")
				}
			})
		}
	}
}

// Damaged backups do not stop a new database from being made; those with content are kept aside.
func TestDamagedBackupsDoNotStopRecreate(t *testing.T) {
	t.Parallel()
	for kind, spoilLive := range bare {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			damageHeader(t, oneBackup(t, dir, 1, userData))
			damageIndex(t, oneBackup(t, dir, 2, userData))
			writeFile(t, oneBackup(t, dir, 3, userData), "")
			mustSQL(t, oneBackup(t, dir, 4, userData), "DROP TABLE info;")
			d := newDB(t, dir)
			spoilLive(t, d.Path())
			u := mustUpdate(t, d)
			if !u.Recreated || len(u.Skipped) != 4 {
				t.Errorf("Recreated=%v Skipped=%v", u.Recreated, u.Skipped)
			}
			if got := mustSQL(t, d.Path(), created); got != complete {
				t.Errorf("new database:\n%s", got)
			}
			if !present(d.skippedPath(1)) || !present(d.skippedPath(2)) || !present(d.backupPath(4)) {
				t.Error("the newest damaged backups were not kept aside")
			}
		})
	}
}

// TestLiveWithoutTables (R20, N5): treated as the empty file, with and without a backup.
func TestLiveWithoutTables(t *testing.T) {
	t.Parallel()
	for name, withBackup := range map[string]bool{"no backup": false, "backup": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if withBackup {
				oneBackup(t, dir, 1, userData)
			}
			d := newDB(t, dir)
			bare["no tables"](t, d.Path())
			u := mustUpdate(t, d)
			if u.Recreated == withBackup || (u.Restored != nil) != withBackup {
				t.Errorf("Recreated=%v Restored=%v", u.Recreated, u.Restored)
			}
			mustUpdate(t, d)
		})
	}
}

// Only the file that was found to hold nothing is replaced, not what has taken its place since.
func TestRecreateLeavesAChangedFile(t *testing.T) {
	t.Parallel()
	d := newDB(t, t.TempDir())
	writeFile(t, d.Path(), "")
	looked, err := os.Lstat(d.Path())
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, d.Path(), "written since")
	mustSQL(t, d.tempPath(), script(t, "gravity.db.sql"))
	if made, err := d.publishNew(looked); made || err != nil || readFile(t, d.Path()) != "written since" {
		t.Errorf("publishNew = %v, %v: a changed file was replaced", made, err)
	}
}

// A file with something in it is never replaced by a new database.
func TestDamagedLiveIsNotRecreated(t *testing.T) {
	t.Parallel()
	dir := userDir(t)
	live := filepath.Join(dir, "gravity.db")
	damageHeader(t, live)
	before := readFile(t, live)
	_, u, err := update(newDB(t, dir), listContent)
	if !errors.Is(err, ErrNoUsableDatabase) || u.Recreated || readFile(t, live) != before {
		t.Errorf("err=%v Recreated=%v", err, u.Recreated)
	}
}
