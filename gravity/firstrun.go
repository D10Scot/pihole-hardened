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
	// incompleteRun is a run that completed but should be repeated: without any list, on a container that started before
	// its network for one, or without a list whose copy could not be used. The database may look ready all the same.
	incompleteRun := false
	for wait := firstRunRetry; ; wait = min(2*wait, firstRunMaxRetry) {
		// Looked at before every attempt: whoever held the lock may have done the work.
		if !incompleteRun && a.alreadyFilled(ctx) {
			return 0
		}
		// The lock is taken and released inside, so that the button works between attempts.
		report, err := a.update(ctx, updateOptions{
			run: a.timing.backgroundRun, downloads: a.timing.backgroundDownloads, list: a.timing.backgroundList,
		})
		if errors.Is(err, errUnsupportedPath) {
			return 1
		}
		if err == nil {
			if err = incomplete(report); err == nil {
				return 0
			}
			incompleteRun = true
		}
		if a.clock.Now().Add(wait).After(giveUp) {
			if errors.Is(err, errNothingDownloaded) {
				a.out.Line("  [✗] No list could be downloaded")
			}
			a.out.Line("  [✗] Giving up on the first update for now; it is tried again at the next start, " +
				"or run it from the web interface")
			return 1
		}
		a.retrying(err, wait)
		<-a.clock.After(wait)
	}
}

// alreadyFilled is false also when the database cannot be read: the update then says what is wrong.
func (a *app) alreadyFilled(ctx context.Context) bool {
	state, err := a.state(ctx)
	if err != nil {
		return false
	}
	filled, err := a.filled(ctx, state)
	return err == nil && filled
}
