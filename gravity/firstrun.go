package main

import (
	"context"
	"errors"
	"time"
)

const (
	firstRunRetry    = 10 * time.Second
	firstRunMaxRetry = 5 * time.Minute
	firstRunFor      = time.Hour
)

// firstRun fills a new database, or completes an upgrade that prepare did not finish, and then is done for good.
func (a *app) firstRun() int {
	ignoreBrokenPipe()
	ctx := context.Background()
	giveUp := a.clock.Now().Add(firstRunFor)
	// fetchedNothing is a run that completed without any list, on a container that started before its network for one.
	// The database then looks ready although it blocks nothing.
	fetchedNothing := false
	for wait := firstRunRetry; ; wait = min(2*wait, firstRunMaxRetry) {
		// Looked at before every attempt: whoever held the lock may have done the work.
		if state, err := a.state(ctx); err == nil && state.ready() && !fetchedNothing {
			return 0
		}
		// The lock is taken and released inside, so that the button works between attempts.
		report, err := a.update(ctx, updateOptions{run: a.timing.backgroundRun, downloads: a.timing.backgroundDownloads})
		switch {
		case errors.Is(err, errUnsupportedPath):
			return 1
		case err == nil && !report.NothingDownloaded():
			return 0
		case err == nil:
			fetchedNothing = true
		}
		if a.clock.Now().Add(wait).After(giveUp) {
			a.out.Line("  [✗] Giving up on the first update; run it from the web interface")
			return 1
		}
		a.out.Line("  [i] Trying the first update again in %s", wait)
		<-a.clock.After(wait)
	}
}
