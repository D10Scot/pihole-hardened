package main

import (
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
	"github.com/D10Scot/pihole-hardened/gravity/internal/run"
)

const (
	week           = 7 * 24 * time.Hour
	weekJitter     = time.Hour
	firstBackoff   = 5 * time.Minute
	maxBackoff     = 6 * time.Hour
	busyRetry      = 5 * time.Minute
	freshSuccess   = time.Hour
	healthySuccess = 8 * 24 * time.Hour
	healthyStart   = time.Hour
)

type clock interface {
	Now() time.Time
	After(time.Duration) <-chan time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time                         { return time.Now() }
func (systemClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// errNothingDownloaded makes a run without a single download one to retry, although it completed.
var errNothingDownloaded = errors.New("no list could be downloaded")

// errCopyUnused makes a run that lost a list, although it has a copy of it, one to retry.
var errCopyUnused = errors.New("the cached copy of a list could not be used")

// incomplete is why a run that completed should still be tried again, or nil.
func incomplete(r run.Report) error {
	switch {
	case r.NothingDownloaded():
		return errNothingDownloaded
	case r.Unused > 0:
		return errCopyUnused
	}
	return nil
}

// retrying tells whoever reads the log that another attempt will be made, and when. The run before it may have ended
// with the success line: err is nil or errNothingDownloaded if all it failed at was downloading.
func (a *app) retrying(err error, wait time.Duration) {
	why := "The update failed"
	switch {
	case errors.Is(err, errNothingDownloaded):
		why = "No list could be downloaded"
	case errors.Is(err, errCopyUnused):
		why = "The cached copy of a list could not be used"
	}
	a.out.Line("  [✗] %s. Trying again in %s, at %s", why, wait, a.clock.Now().Add(wait).UTC().Format("15:04:05 UTC"))
}

// schedule is the scheduler's loop.
type schedule struct {
	clock clock
	// attempt runs one update and stops when ctx ends, except for a swap that has begun.
	attempt func(context.Context) error
	// swapping reports that a swap is under way.
	swapping func() bool
	// succeeded records a success for scheduler-health.
	succeeded func(time.Time)
	// retrying announces the next attempt after a failure.
	retrying func(error, time.Duration)
	jitter   func() time.Duration
	stopWait time.Duration
}

// run updates now, unless the last success is fresh, and then keeps the database up to date until ctx ends.
func (s schedule) run(ctx context.Context, lastSuccess time.Time) {
	var wait time.Duration
	if age := s.clock.Now().Sub(lastSuccess); !lastSuccess.IsZero() && age >= 0 && age < freshSuccess {
		wait = week - age + s.jitter()
	}
	backoff := firstBackoff
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.clock.After(wait):
		}
		err, finished := s.interruptible(ctx)
		switch {
		case !finished || ctx.Err() != nil:
			return
		case errors.Is(err, gravdb.ErrBusy):
			// Someone else is updating: not a failure.
			wait = busyRetry
		case err != nil:
			wait, backoff = backoff, min(2*backoff, maxBackoff)
			s.retrying(err, wait)
		default:
			s.succeeded(s.clock.Now())
			wait, backoff = week+s.jitter(), firstBackoff
		}
	}
}

// interruptible runs one attempt. When ctx ends, the attempt has stopWait to stop, or as long as a swap needs; after
// that it is abandoned, and leaving the process ends it.
func (s schedule) interruptible(ctx context.Context) (err error, finished bool) {
	done := make(chan error, 1)
	go func() { done <- s.attempt(ctx) }()
	select {
	case err := <-done:
		return err, true
	case <-ctx.Done():
	}
	select {
	case err := <-done:
		return err, true
	case <-s.clock.After(s.stopWait):
	}
	if s.swapping() {
		return <-done, true
	}
	return nil, false
}

func (a *app) scheduler() int {
	// As PID 1 there is no default action for a signal: without a handler of our own SIGTERM would do nothing useful.
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	ignoreBrokenPipe()

	lastSuccess, err := a.lastSuccess(ctx)
	if err != nil {
		a.out.Line("  [i] %v", err)
	}
	health := a.newHealth(lastSuccess)
	// Without the file only the health check suffers. Updating goes on.
	if err := a.saveHealth(health); err != nil {
		a.out.Line("  [i] Could not write the scheduler's state: %v", err)
	}
	var swapping atomic.Bool
	schedule{
		clock:    a.clock,
		retrying: a.retrying,
		swapping: swapping.Load,
		stopWait: a.timing.stopWait,
		jitter:   func() time.Duration { return rand.N(weekJitter) },
		succeeded: func(at time.Time) {
			health.LastSuccess = at.Unix()
			if err := a.saveHealth(health); err != nil {
				a.out.Line("  [i] Could not write the scheduler's state: %v", err)
			}
		},
		attempt: func(ctx context.Context) (err error) {
			// A panic on this goroutine would pass main's recover.
			defer func() {
				if r := recover(); r != nil {
					a.out.Line("  [✗] Internal error: %v", r)
					err = errors.New("internal error")
				}
			}()
			report, err := a.update(ctx, updateOptions{
				run: a.timing.backgroundRun, downloads: a.timing.backgroundDownloads, list: a.timing.backgroundList,
				swapping: swapping.Store,
			})
			if err == nil {
				return incomplete(report)
			}
			return err
		},
	}.run(ctx, lastSuccess)
	a.out.Line("  [i] Scheduler stopped")
	return 0
}
