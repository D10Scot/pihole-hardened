// Package gravdb creates, migrates, rebuilds and replaces the gravity database.
//
// It replaces a user's live database, so the order of its steps is what keeps that database whole across a crash:
// Lock, Create, Recover, Build, then the lists (Lists, CheckList, Parse, Failed), Finish and Swap.
package gravdb

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/D10Scot/pihole-hardened/gravity/internal/ftl"
)

const (
	// SchemaVersion is the database layout this package builds, the one in gravity.db.sql.
	SchemaVersion = 21
	// backupCount is how many backups are kept.
	backupCount = 10
	// scriptPathLiteral is the live database as upstream's copy and resync scripts name it.
	scriptPathLiteral = "/etc/pihole/gravity.db"
)

// limits are how long a run waits. They belong to the DB so that a test can shorten its own.
type limits struct {
	// locked bounds every child that can hold a lock on the live file, so that a hanging one does not keep writers
	// out for long. A schema migration and every read of the live file have long instead: they can be slow on a large
	// database, and killing one that is only slow would repeat on every run.
	locked, long time.Duration
	// busy is how long every statement waits for another connection's lock, in the shell's words.
	busy string
	// lockWait covers SQLite's own busy timeout with room to spare.
	lockWait time.Duration
	// copyPause is the wait before a copy that failed with BUSY is tried again.
	copyPause time.Duration
}

var defaultLimits = limits{
	locked:    time.Minute,
	long:      10 * time.Minute,
	busy:      ".timeout 30000",
	lockWait:  40 * time.Second,
	copyPause: 500 * time.Millisecond,
}

// Config says where things are.
type Config struct {
	// Dir holds gravity.db. It must be absolute.
	Dir string
	// TmpDir is SQLite's temporary directory, on the same volume. Empty means Dir/gravity_tmp.
	TmpDir string
	// FTL runs the children. TmpDir and Lock are set by this package.
	FTL ftl.Runner
	// SQL holds gravity.db.sql, gravity_copy.sql, gravity_resync.sql and migrations/.
	SQL fs.FS
	// Free returns the free bytes of the volume holding dir. Nil means statfs.
	Free func(dir string) (uint64, error)
	// MaxDatabase is the largest indexed database a list may lead to. Zero means 1 GiB.
	MaxDatabase int64
}

// DB is one gravity database directory.
type DB struct {
	dir, tmpDir string
	runner      ftl.Runner
	free        func(string) (uint64, error)
	maxDatabase int64

	template, copyScript, resyncScript string
	migrations                         map[int]string

	limits limits

	// Tests reach into the swap through these.
	afterLock, afterResync func()
}

// New reads and checks the scripts. It touches nothing on disk.
func New(cfg Config) (*DB, error) {
	d := &DB{dir: cfg.Dir, tmpDir: cfg.TmpDir, runner: cfg.FTL, free: cfg.Free, limits: defaultLimits,
		maxDatabase: cfg.MaxDatabase}
	if d.tmpDir == "" {
		d.tmpDir = filepath.Join(d.dir, "gravity_tmp")
	}
	if d.free == nil {
		d.free = freeBytes
	}
	for _, dir := range []string{d.dir, d.tmpDir} {
		if !filepath.IsAbs(dir) || strings.ContainsFunc(dir, unicode.IsControl) {
			return nil, fmt.Errorf("directory %q must be absolute and without control characters", dir)
		}
	}
	d.runner.TmpDir = d.tmpDir
	return d, d.readScripts(cfg.SQL)
}

func (d *DB) readScripts(sqlFS fs.FS) error {
	read := func(name string) (string, error) {
		b, err := fs.ReadFile(sqlFS, name)
		if err != nil {
			return "", fmt.Errorf("reading the SQL script %s: %w", name, err)
		}
		return string(b), nil
	}
	var err error
	if d.template, err = read("gravity.db.sql"); err != nil {
		return err
	}
	if d.copyScript, err = read("gravity_copy.sql"); err != nil {
		return err
	}
	if d.resyncScript, err = read("gravity_resync.sql"); err != nil {
		return err
	}
	// Fail at start, not halfway through a run, if a script no longer names the database the way we expect.
	for _, script := range []string{d.copyScript, d.resyncScript} {
		if _, err := replacePath(script, scriptPathLiteral); err != nil {
			return err
		}
	}
	d.migrations = map[int]string{}
	for v := 1; v < SchemaVersion; v++ {
		if d.migrations[v], err = read(fmt.Sprintf("migrations/%d_to_%d.sql", v, v+1)); err != nil {
			return err
		}
	}
	return nil
}

// replacePath points upstream's script at source. The literal must occur exactly once: with none the script would
// read some other database, and a second one would mean we no longer understand the script.
func replacePath(script, source string) (string, error) {
	quoted := "'" + scriptPathLiteral + "'"
	if n, q := strings.Count(script, scriptPathLiteral), strings.Count(script, quoted); n != 1 || q != 1 {
		return "", fmt.Errorf("the SQL script names %s %d times (%d as a string literal), want exactly once",
			scriptPathLiteral, n, q)
	}
	return strings.Replace(script, quoted, "'"+strings.ReplaceAll(source, "'", "''")+"'", 1), nil
}

func (d *DB) path(name string) string { return filepath.Join(d.dir, name) }

// Path is the live database.
func (d *DB) Path() string          { return d.path("gravity.db") }
func (d *DB) tempPath() string      { return d.path("gravity.db_temp") }
func (d *DB) backupDir() string     { return d.path("gravity_backups") }
func (d *DB) restorePath() string   { return d.path("gravity.db.restore") }
func (d *DB) newBackupPath() string { return filepath.Join(d.backupDir(), "gravity.db.new") }

func (d *DB) backupPath(n int) string {
	return filepath.Join(d.backupDir(), fmt.Sprintf("gravity.db.%d", n))
}

func (d *DB) run(ctx context.Context, lock *Lock, c ftl.Command) (ftl.Result, error) {
	r := d.runner
	r.Lock = lock.file
	return r.Run(ctx, c)
}

// shell runs statements given as arguments. The shell creates a missing file, so a missing one is an error here.
func (d *DB) shell(ctx context.Context, lock *Lock, db string, maxOutput int, sql ...string) (ftl.Result, error) {
	if _, err := regularFile(db); err != nil {
		return ftl.Result{}, err
	}
	// A read of the live file can hang, on a pipe in place of a journal for one, and an orphaned child keeps the run
	// lock. The limit is the long one: the first read may have a hot journal to roll back.
	if db == d.Path() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.limits.long)
		defer cancel()
	}
	args := append([]string{"sqlite3", "-ni", db, d.limits.busy}, sql...)
	res, err := d.run(ctx, lock, ftl.Command{Args: args, MaxStdout: maxOutput})
	if err == nil && res.Truncated {
		err = errors.New("pihole-FTL printed more than the answer can be")
	}
	return res, err
}

// query returns the output of one statement, without the final newline.
func (d *DB) query(ctx context.Context, lock *Lock, db, sql string) (string, error) {
	res, err := d.shell(ctx, lock, db, 0, sql)
	return strings.TrimSuffix(res.Stdout, "\n"), err
}

// liveInfo stats the live database. A link is refused: replacing it would leave the file it points to as it was.
func (d *DB) liveInfo() (os.FileInfo, error) {
	info, err := os.Lstat(d.Path())
	switch {
	case err != nil:
		return nil, err
	case info.Mode()&os.ModeSymlink != 0:
		return nil, fmt.Errorf("%s is a symbolic link, which is not supported: move the database it points to here, "+
			"or mount the directory that holds it at %s", d.Path(), d.dir)
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file: remove or rename it", d.Path())
	}
	return info, nil
}

// script feeds a script on stdin. ".bail on" comes first because upstream's scripts otherwise carry on after an error
// and still raise the schema version.
func (d *DB) script(ctx context.Context, lock *Lock, db, script string) error {
	return d.scriptWithin(ctx, lock, db, script, d.limits.locked)
}

// scriptWithin is script with its own limit for the case that db is the live file.
func (d *DB) scriptWithin(ctx context.Context, lock *Lock, db, script string, liveLimit time.Duration) error {
	input := ".bail on\n" + d.limits.busy + "\n" + script
	if db == d.Path() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, liveLimit)
		defer cancel()
	}
	_, err := d.run(ctx, lock, ftl.Command{Args: []string{"sqlite3", "-ni", db}, Stdin: input})
	return err
}

// regularFile stats path without following a symbolic link: replacing a link by rename would not replace its target.
func regularFile(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return info, nil
}

func exists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}
