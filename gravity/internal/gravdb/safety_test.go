package gravdb

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- a stand-in for pihole-FTL that misbehaves on purpose ---------------------

const fakeName = "ftlfake"

// actAsFake runs the real program, except as the file "how" beside it says: "hang-integrity" never answers the
// integrity check of the live file, "link:<target>" puts a link to target where the temporary database was, as a
// process that controls the volume could at any moment.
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
	if string(how) == "hang-integrity" && strings.Contains(args, "/gravity.db ") && strings.Contains(args, "integrity_check") {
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
	fake(t, d, "hang-integrity")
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

// Backups that are damaged hold nothing to lose.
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
