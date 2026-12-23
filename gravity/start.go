package main

import (
	"context"
	"errors"
	"fmt"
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
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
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
func (a *app) beforeFTL(stop <-chan os.Signal) (stopped bool) {
	var code int
	defer a.recovered(&code)

	if a.waitForPrepare(stop) {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), configTimeout)
	defer cancel()
	if err := a.recordDatabasePath(ctx); err != nil {
		a.out.Line("  [i] Could not record files.gravity: %v", err)
	}
	// Before the last look for a stop, so that it is not started for a container that is going away.
	if pending(stop) {
		return true
	}
	if err := a.child("first-run").Start(); err != nil {
		a.out.Line("  [✗] Could not start the first update: %v", err)
	}
	return pending(stop)
}

func pending(stop <-chan os.Signal) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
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
func (a *app) waitForPrepare(stop <-chan os.Signal) (stopped bool) {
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
	case <-stop:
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
	lock, err := a.lockWithin(db, a.timing.lockWait)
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

// lockWithin waits a short time for the lock.
func (a *app) lockWithin(db *gravdb.DB, wait time.Duration) (*gravdb.Lock, error) {
	deadline := a.clock.Now().Add(wait)
	for {
		lock, err := db.Lock()
		if !errors.Is(err, gravdb.ErrBusy) || !a.clock.Now().Before(deadline) {
			return lock, err
		}
		<-a.clock.After(100 * time.Millisecond)
	}
}
