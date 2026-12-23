package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
)

// start is the image's entry point. It prepares the database, leaves a first update running and becomes FTL. Nothing
// that goes wrong before that may keep the DNS server from starting.
func (a *app) start() int {
	// The signal mask belongs to the thread, and it is the thread that execs.
	runtime.LockOSThread()
	// As PID 1 the kernel would otherwise discard a SIGTERM or, with Go's handler, this process would die from it at
	// any point. A SIGHUP, which reloads FTL, must not end the container just because FTL is not there yet.
	// A context, so that the stop is still there after whatever was interrupted by it.
	stop, release := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer release()
	signal.Notify(make(chan os.Signal, 1), syscall.SIGHUP)

	if a.beforeFTL(stop) {
		// The container is being stopped. Becoming FTL now would lose the request, and FTL would run until Docker
		// kills it.
		a.out.Line("  [i] Stop requested during start-up, not starting FTL")
		return 0
	}
	return a.execFTL()
}

// beforeFTL does what precedes the exec and reports whether a stop was requested meanwhile. A panic in it is printed
// and goes no further.
func (a *app) beforeFTL(stop context.Context) (stopped bool) {
	var code int
	defer a.recovered(&code)

	if a.waitForPrepare(stop) {
		return true
	}
	ctx, cancel := context.WithTimeout(stop, configTimeout)
	defer cancel()
	if err := a.recordDatabasePath(ctx); err != nil && stop.Err() == nil {
		a.out.Line("  [i] Could not record files.gravity: %v", err)
	}
	// Before the last look for a stop, so that it is not started for a container that is going away.
	if stop.Err() != nil {
		return true
	}
	if err := a.child("first-run").Start(); err != nil {
		a.out.Line("  [✗] Could not start the first update: %v", err)
	}
	return stop.Err() != nil
}

// child is this program again. Its output goes straight to the container's log: a pipe would lose its reader at the
// exec, and a child still writing would die of it.
func (a *app) child(command string) *exec.Cmd {
	cmd := exec.Command(a.self, command)
	cmd.Args[0] = "pihole"
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.Env = a.environ
	return cmd
}

// waitForPrepare runs prepare and waits for it. One that takes too long is left running, to finish as a child of FTL:
// killing it would only make the same work start again.
func (a *app) waitForPrepare(stop context.Context) (stopped bool) {
	cmd := a.child("prepare")
	if err := cmd.Start(); err != nil {
		a.out.Line("  [✗] Could not prepare the gravity database: %v", err)
		return false
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			a.out.Line("  [i] Preparing the gravity database did not succeed: %v", err)
		}
	case <-a.clock.After(a.timing.prepareWait):
		a.out.Line("  [i] Still preparing the gravity database, starting FTL meanwhile")
	case <-stop.Done():
		// Give it a moment: ending this process kills it, which the database survives but a migration would repeat.
		select {
		case <-done:
		case <-a.clock.After(a.timing.stopWait):
		}
		return true
	}
	return false
}

func (a *app) execFTL() int {
	err := defaultSignals()
	if err != nil {
		a.out.Line("  [i] Could not reset the signals: %v", err)
	}
	// The full path as argv[0]: FTL starts itself again by it.
	err = syscall.Exec(a.ftl, []string{a.ftl, "no-daemon"}, a.environ)
	a.out.Line("  [✗] Could not start %s: %v", a.ftl, err)
	return 1
}

// prepare brings the database into a state FTL can start on: there, recovered from an interrupted run, and of the
// current schema.
func (a *app) prepare() int {
	if err := a.prepareDatabase(context.Background()); err != nil {
		a.out.Line("  [✗] Preparing the gravity database: %v", err)
		return 1
	}
	return 0
}

func (a *app) prepareDatabase(ctx context.Context) (err error) {
	db, err := a.database()
	if err != nil {
		return err
	}
	lock, err := a.lockToPrepare(ctx, db)
	if errors.Is(err, errNothingToPrepare) {
		a.out.Line("  [i] Another gravity run is at work on a database that is ready, not waiting for it")
		return nil
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	created, err := db.Create(ctx, lock)
	if err != nil {
		return err
	}
	if created {
		a.out.Line("  [✓] Created a new gravity database")
	}
	update, err := db.Recover(ctx, lock)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, update.Discard(ctx)) }()
	// A damaged file is left for the update, which knows how to restore it.
	if update.Damaged {
		return nil
	}
	state, err := a.state(ctx)
	if err != nil || state.version == gravdb.SchemaVersion {
		return err
	}
	// gravdb has no step that only migrates. Building the new database migrates the live one first; the new one is
	// thrown away again.
	a.out.Line("  [i] Upgrading the gravity database from version %d", state.version)
	if err := update.Build(ctx); err != nil {
		return fmt.Errorf("upgrading: %w", err)
	}
	return nil
}

var errNothingToPrepare = errors.New("the database is in use and ready")

// lockToPrepare waits a short time for the lock, and not at all if whoever holds it works on a database that FTL can
// start on: the scheduler may hold it for half an hour, and DNS must not come up late because of that.
func (a *app) lockToPrepare(ctx context.Context, db *gravdb.DB) (*gravdb.Lock, error) {
	lock, err := db.Lock()
	if errors.Is(err, gravdb.ErrBusy) && a.usableAsIs(ctx) {
		return nil, errNothingToPrepare
	}
	deadline := a.clock.Now().Add(a.timing.lockWait)
	for errors.Is(err, gravdb.ErrBusy) && a.clock.Now().Before(deadline) {
		<-a.clock.After(100 * time.Millisecond)
		lock, err = db.Lock()
	}
	return lock, err
}

// usableAsIs is a database with nothing left to recover and of the current version. The journals are looked for first,
// so that SQLite does not open such a file without the lock, and it is not kept waiting for one that is locked.
func (a *app) usableAsIs(ctx context.Context) bool {
	for _, suffix := range []string{"-journal", "-wal"} {
		if _, err := os.Lstat(a.gravityDB() + suffix); !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	state, err := a.state(ctx)
	return err == nil && state.version == gravdb.SchemaVersion
}
