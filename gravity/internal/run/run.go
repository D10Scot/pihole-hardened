// Package run is one update of the gravity database: it puts the downloader, the lists cache and the database steps in
// the order that keeps the user's blocking.
package run

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
)

// Config is what one update needs.
type Config struct {
	DB Database
	// OpenCache is called once the lock is held.
	OpenCache func() (Cache, error)
	Fetcher   Fetcher
	Out       *Printer
	// Force asks for every list again, keeping the copies to fall back on.
	Force bool
	// RunLimit bounds the whole run and DownloadLimit, within it, the downloads. Zero means no limit.
	RunLimit, DownloadLimit time.Duration
	// CheckLimit bounds one run of the parser over a list's file. Zero means no limit.
	CheckLimit time.Duration
	// Swapping, if set, is told when the swap starts and ends. A shutdown waits for it.
	Swapping func(bool)
}

// Report counts the lists of a finished run.
type Report struct {
	// Enabled lists, and of those the ones that were downloaded or confirmed unchanged.
	Enabled, Downloaded int
	// Cached failed to download and used the copy; Failed have nothing.
	Cached, Failed int
	// Unused are the failed lists that have a copy which could not be used in this run. It was not the copy's fault, so
	// whoever can try again should.
	Unused int
}

// NothingDownloaded is a run that completed but could not fetch any of the lists it had.
func (r Report) NothingDownloaded() bool { return r.Enabled > 0 && r.Downloaded == 0 }

type update struct {
	cfg     Config
	out     *Printer
	rebuild Rebuild
	cache   Cache
	report  Report
	// reserved is the room to leave free while the current list is checked.
	reserved int64
}

func limited(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	if limit <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, limit)
}

// Update runs one update and prints what happens. The success line is printed only if the returned error is nil.
func Update(ctx context.Context, cfg Config) (Report, error) {
	u := &update{cfg: cfg, out: cfg.Out}
	ctx, cancel := limited(ctx, cfg.RunLimit)
	defer cancel()
	err := u.locked(ctx)
	switch {
	case errors.Is(err, gravdb.ErrBusy):
		u.out.Line("  [✗] Another gravity run is in progress, not starting a second one")
	case errors.Is(err, gravdb.ErrCopyFailed):
		u.out.Line("  [✗] The gravity database is healthy but could not be processed. It was kept, and blocking "+
			"continues with the old lists (%v)", err)
	case errors.Is(err, gravdb.ErrNoSpace):
		u.out.Line("  [✗] %v", err)
		u.out.Line("  [i] The old database was kept. Free space on the volume and run the update again")
	case err != nil:
		u.out.Line("  [✗] %v", err)
	default:
		u.out.Blank()
		u.out.Done()
	}
	return u.report, err
}

func (u *update) locked(ctx context.Context) error {
	lock, err := u.cfg.DB.Lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	u.out.Line("  [i] Neutrino emissions detected...")
	u.out.Blank()
	created, err := u.cfg.DB.Create(ctx, lock)
	if err != nil {
		return err
	}
	if created {
		u.out.Line("  [✓] Creating new gravity database")
	}
	if u.rebuild, err = u.cfg.DB.Recover(ctx, lock); err != nil {
		return err
	}
	return u.recovered(ctx)
}

// recovered is everything after Recover. Whatever happens, the unfinished database and downloads are removed.
func (u *update) recovered(ctx context.Context) (err error) {
	defer func() {
		if derr := u.rebuild.Discard(ctx); derr != nil {
			u.out.Line("  [i] Could not remove the unfinished database: %v", derr)
		}
	}()
	if u.cache, err = u.cfg.OpenCache(); err != nil {
		return fmt.Errorf("opening the lists cache: %w", err)
	}
	if err := u.cache.RemoveUnfinished(); err != nil {
		return fmt.Errorf("removing unfinished downloads: %w", err)
	}
	swapped := false
	defer func() {
		if swapped {
			return
		}
		if rerr := u.cache.RemoveUnfinished(); rerr != nil {
			u.out.Line("  [i] Could not remove unfinished downloads: %v", rerr)
		}
	}()
	// At the end, as a restore moves them only when it swaps, and also after a failure that came after a move.
	defer u.nameKept()
	set, err := u.build(ctx)
	if err != nil {
		return err
	}
	if err := u.lists(ctx, set); err != nil {
		return err
	}
	if err := u.finish(ctx); err != nil {
		return err
	}
	if err := u.swap(ctx); err != nil {
		return err
	}
	swapped = true
	u.prune(set)
	return nil
}

// nameKept says where the backups that were moved out of the rotation are now.
func (u *update) nameKept() {
	for _, s := range u.rebuild.Skipped() {
		if s.Kept != "" {
			u.out.Line("  [i] Backup gravity.db.%d was kept as %s", s.Number, s.Kept)
		}
	}
}

func (u *update) build(ctx context.Context) (gravdb.ListSet, error) {
	err := u.rebuild.Build(ctx)
	// Also after a failure: which backups there are and why none would do is what the user needs then.
	for _, s := range u.rebuild.Skipped() {
		u.out.Line("  [✗] Backup gravity.db.%d could not be used: %v", s.Number, s.Err)
	}
	if err != nil {
		return gravdb.ListSet{}, err
	}
	u.out.Line("  [✓] Preparing new gravity database")
	if r := u.rebuild.Restored(); r != nil {
		u.out.Line("  [✓] Successfully restored from backup (gravity.db.%d at %s)",
			r.Number, r.Time.UTC().Format("2006-01-02 15:04:05 UTC"))
	}
	if u.rebuild.Recreated() {
		u.out.Line("  [i] The gravity database was empty and no backup was usable: it was replaced by a new one " +
			"with the default list")
	}
	set, err := u.rebuild.Lists(ctx)
	if err != nil {
		return set, err
	}
	u.out.Line("  [✓] Pulling blocklist source list into range")
	if len(set.Lists)+len(set.Rejected)+set.Excess == 0 {
		u.out.Line("  [i] No source list found, or it is empty")
	}
	for _, r := range set.Rejected {
		u.out.Line("  [✗] Invalid list %d, ignoring it: %s", r.ID, r.Reason)
	}
	if set.Excess > 0 {
		u.out.Line("  [✗] Too many lists: %d over the limit of %d were not used", set.Excess, gravdb.MaxLists)
	}
	broken := len(set.Rejected) + set.Excess
	u.report.Enabled, u.report.Failed = len(set.Lists)+broken, broken
	return set, nil
}

func (u *update) finish(ctx context.Context) error {
	u.out.Blank()
	u.out.Line("  [i] Building tree and optimizing database...")
	if err := u.rebuild.Finish(ctx); err != nil {
		return err
	}
	u.out.Line("  [✓] Building tree and optimizing database")
	totals, err := u.rebuild.Totals(ctx)
	if err != nil {
		return err
	}
	u.out.Line("  [i] Number of gravity domains: %d unique domains", totals.Blocked)
	u.out.Line("  [i] Number of antigravity domains: %d unique domains", totals.Allowed)
	return nil
}

func (u *update) swap(ctx context.Context) error {
	if u.cfg.Swapping != nil {
		u.cfg.Swapping(true)
		defer u.cfg.Swapping(false)
	}
	// A run in which no list's server gave anything says nothing new worth a backup.
	if u.report.NothingDownloaded() {
		u.rebuild.KeepBackups()
	}
	result, err := u.rebuild.Swap(ctx)
	if err != nil {
		return err
	}
	u.out.Line("  [✓] Swapping databases")
	u.out.Line("  [i] The database was locked for %s", result.Held.Round(time.Millisecond))
	for _, w := range result.Warnings {
		u.out.Line("  [i] Warning: %v", w)
	}
	if u.rebuild.Restored() != nil {
		u.out.Line("  [i] Changes to lists, domains, groups and clients made since that backup are lost")
	}
	return nil
}

// prune removes the copies of lists that are gone. It runs only after a successful swap.
func (u *update) prune(set gravdb.ListSet) {
	// An enabled list keeps its copy whether this run used it or not. Excess lists that Over leaves out have no
	// usable address, so there is nothing of theirs to keep.
	enabled := map[int64]string{}
	for _, l := range slices.Concat(set.Lists, set.Over) {
		enabled[int64(l.ID)] = l.Address
	}
	if err := u.cache.Prune(enabled); err != nil {
		u.out.Line("  [i] Warning: could not clean the lists cache: %v", err)
		return
	}
	u.out.Line("  [✓] Cleaning up stray matter")
}
