package run

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/D10Scot/pihole-hardened/gravity/internal/cache"
	"github.com/D10Scot/pihole-hardened/gravity/internal/fetch"
	"github.com/D10Scot/pihole-hardened/gravity/internal/ftl"
	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
)

// lists handles the lists one after another. Each ends in Parse or in Failed. An error ends the run.
func (u *update) lists(ctx context.Context, set gravdb.ListSet) error {
	downloads, cancel := limited(ctx, u.cfg.DownloadLimit)
	defer cancel()
	reserved := u.reservations(ctx, set.Lists)
	for i, l := range set.Lists {
		u.reserved = reserved[i]
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("the run was stopped: %w", err)
		}
		if err := u.cfg.DB.CheckSpace(0); err != nil {
			return err
		}
		if err := u.list(ctx, downloads, l); err != nil {
			return err
		}
	}
	return nil
}

// cached is the copy a list may fall back on.
type cached struct {
	cache.Entry
	ok bool
}

// list handles one list. ctx bounds the run and downloads, within it, the download.
func (u *update) list(ctx, downloads context.Context, l gravdb.List) error {
	u.out.Blank()
	kind := "blocklist"
	if l.Kind == gravdb.Allow {
		kind = "allowlist"
	}
	u.out.Line("  [i] Target: %s (%s)", Redact(l.Address), kind)
	entry, err := u.cache.Load(int64(l.ID), l.Address)
	have := cached{entry, err == nil}
	if err != nil && !errors.Is(err, cache.ErrNoCopy) {
		u.out.Line("  [i] The cached copy cannot be read: %v", err)
	}
	// A list that the time budget does not reach counts as a failed download.
	if downloads.Err() != nil {
		u.out.Line("  [✗] Status: not downloaded, the time for downloads is used up")
		return u.fallBack(ctx, l, have)
	}
	return u.download(ctx, downloads, l, have)
}

func (u *update) download(ctx, downloads context.Context, l gravdb.List, have cached) error {
	temp, err := u.cache.NewTemp(int64(l.ID))
	if err != nil {
		return fmt.Errorf("creating a download file: %w", err)
	}
	// After Store the file has another name, and this finds nothing.
	defer os.Remove(temp.Name())

	var v fetch.Validators
	if have.ok {
		v.ETag, v.LastModified = have.Validators(u.cfg.Force)
	}
	space := func() error { return u.cfg.DB.CheckSpace(0) }
	res, fetchErr := u.cfg.Fetcher.Fetch(downloads, l.Address, v, temp, space)
	closeErr := temp.Close()
	switch {
	case errors.Is(fetchErr, gravdb.ErrNoSpace):
		// Without the download the reserve may be free again, and then only this list is short of space.
		discard(temp.Name())
		if err := u.cfg.DB.CheckSpace(0); err != nil {
			return fmt.Errorf("downloading a list: %w", err)
		}
		u.out.Line("  [✗] Status: %v", fetchErr)
	case ctx.Err() != nil:
		return fmt.Errorf("the run was stopped: %w", ctx.Err())
	case fetchErr != nil:
		u.out.Line("  [✗] Status: %v", fetchErr)
	case res.Status == fetch.NotModified && have.ok:
		return u.unchanged(ctx, l, have)
	case res.Status != fetch.Modified:
		u.out.Line("  [✗] Status: unexpected answer from the server")
	case closeErr != nil:
		u.out.Line("  [✗] Status: could not save the downloaded list: %v", closeErr)
	default:
		return u.modified(ctx, l, have, temp.Name(), res)
	}
	// The copy has to fit in the space that is left without what was downloaded.
	discard(temp.Name())
	return u.fallBack(ctx, l, have)
}

// discard removes a download that is not going to be used, at once, to give back its space. What is left of it is
// removed again at the end of the run.
func discard(path string) { _ = os.Remove(path) }

func (u *update) unchanged(ctx context.Context, l gravdb.List, have cached) error {
	u.out.Line("  [✓] Status: No changes detected")
	if _, ok, err := u.checkCopy(ctx, l, have.Path); err != nil {
		return err
	} else if !ok {
		return u.keepCopy(ctx, l)
	}
	u.report.Downloaded++
	return u.parseCopy(ctx, l, have.Path, gravdb.StatusUnchanged)
}

// parseCopy parses content that this response did not bring. Where a copy came from is not recorded: it may have been
// downloaded from an address on the local network, whatever the name leads to today. Calling it private stops the
// parser from echoing the lines it rejects, which would show what is there.
func (u *update) parseCopy(ctx context.Context, l gravdb.List, file string, status gravdb.Status) error {
	return u.parse(ctx, l, file, status, true)
}

// checked is what came of running the parser over a file.
type checked struct {
	counts gravdb.Counts
	// failed is why the file cannot be used, or nil.
	failed error
	// crashed is set when the parser itself exited non-zero or was killed, in its own time. Only that says something
	// about the file: a limit that all lists share, a timeout or a failure to read do not.
	crashed bool
}

// check runs the parser over a file without the database. A file that fails is not used; only the run being stopped
// is an error.
func (u *update) check(ctx context.Context, l gravdb.List, file string, fresh *gravdb.Fresh) (checked, error) {
	limit, cancel := limited(ctx, u.cfg.CheckLimit)
	defer cancel()
	counts, err := u.rebuild.CheckList(limit, l, file, fresh)
	// Only the run's own end stops the run; a check that used up its time fails the list.
	if ctx.Err() != nil {
		return checked{}, fmt.Errorf("the run was stopped: %w", ctx.Err())
	}
	if err == nil {
		return checked{counts: counts}, nil
	}
	u.out.Line("  [✗] The list cannot be used: %v", err)
	var exit *ftl.ExitError
	return checked{failed: err, crashed: limit.Err() == nil && errors.As(err, &exit)}, nil
}

var errCopyFailsParser = errors.New("the parser failed twice on the cached copy of a list. The copy was deleted and " +
	"the old database kept; the next run downloads the list again")

// checkCopy checks a cached copy before it is used, and reports whether it can be. It passed this check when it was
// stored, so a parser that fails on it now is likely to be a passing fault, such as a lack of memory, and is tried once
// more. A second failure removes the copy and ends the run: going on would drop the list's domains, and keeping the
// copy would stop every later run here. Any other failure leaves the copy alone. A copy only has to fit beside what is in
// the database already: the room kept for other lists is never taken from it.
func (u *update) checkCopy(ctx context.Context, l gravdb.List, file string) (gravdb.Counts, bool, error) {
	c, err := u.check(ctx, l, file, nil)
	if err == nil && c.crashed {
		u.out.Line("  [i] Checking the cached copy once more")
		c, err = u.check(ctx, l, file, nil)
	}
	// The list fitted when its copy was stored: the volume is now too full for what it held before, and going on would
	// drop it. Only newly downloaded content fails alone for lack of space.
	if err == nil && errors.Is(c.failed, gravdb.ErrNoSpace) {
		return c.counts, false, fmt.Errorf("checking the cached copy of a list: %w", c.failed)
	}
	if err != nil || !c.crashed {
		return c.counts, err == nil && c.failed == nil, err
	}
	// Without its file the cache has no copy of this list any more.
	if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return c.counts, false, fmt.Errorf("removing a cached copy that the parser cannot read: %w", err)
	}
	return c.counts, false, errCopyFailsParser
}

// keepCopy is a list whose cached copy cannot be used this time, through no known fault of the copy.
func (u *update) keepCopy(ctx context.Context, l gravdb.List) error {
	u.out.Line("  [✗] List failed: its cached copy cannot be used in this run and is kept")
	u.report.Failed++
	u.report.Unused++
	return u.rebuild.Failed(ctx, l)
}

// modified is a new body: check it, parse it into the new database, and only then let it replace the copy.
func (u *update) modified(ctx context.Context, l gravdb.List, have cached, file string, res fetch.Result) error {
	u.out.Line("  [✓] Status: Retrieval successful")
	admit := &gravdb.Fresh{Reserved: u.reserved}
	if info, err := os.Stat(have.Path); have.ok && err == nil {
		admit.Replaced = info.Size()
	}
	fresh, err := u.check(ctx, l, file, admit)
	if err != nil {
		return err
	}
	if fresh.failed != nil {
		discard(file)
		return u.fallBack(ctx, l, have)
	}
	// An empty reply must not push out a copy that still has names.
	if fresh.counts.Names() == 0 && have.ok {
		// It is not needed either way, and its size must not leave the copy without space.
		discard(file)
		old, ok, err := u.checkCopy(ctx, l, have.Path)
		if err != nil {
			return err
		}
		// Going on with the empty reply would put it in the copy's place.
		if !ok {
			return u.keepCopy(ctx, l)
		}
		if old.Names() > 0 {
			u.out.Line("  [i] Received a list without any domain")
			return u.useCopy(ctx, l, have.Path)
		}
		// Neither has a name, so the copy stands for both.
		status := u.compare(have, res)
		u.report.Downloaded++
		return u.parseCopy(ctx, l, have.Path, status)
	}
	status := u.compare(have, res)
	u.report.Downloaded++
	if err := u.parse(ctx, l, file, status, res.Private); err != nil {
		return err
	}
	if err := u.cache.Store(int64(l.ID), l.Address, file, res.ETag, res.LastModified, fresh.counts.Estimate); err != nil {
		u.out.Line("  [i] Warning: could not keep a copy of the list: %v", err)
	}
	return nil
}

// compare says whether a download differs from the copy.
func (u *update) compare(have cached, res fetch.Result) gravdb.Status {
	if have.ok && have.SHA256 == res.SHA256 {
		u.out.Line("  [i] List stayed unchanged")
		return gravdb.StatusUnchanged
	}
	u.out.Line("  [i] List has been updated")
	return gravdb.StatusUpdated
}

// fallBack is a failed download: use the copy if it passes the parser, else the list has nothing.
func (u *update) fallBack(ctx context.Context, l gravdb.List, have cached) error {
	if !have.ok {
		return u.nothing(ctx, l)
	}
	if _, ok, err := u.checkCopy(ctx, l, have.Path); err != nil {
		return err
	} else if !ok {
		return u.keepCopy(ctx, l)
	}
	return u.useCopy(ctx, l, have.Path)
}

func (u *update) useCopy(ctx context.Context, l gravdb.List, file string) error {
	u.out.Line("  [✗] List download failed: using previously cached list")
	u.report.Cached++
	return u.parseCopy(ctx, l, file, gravdb.StatusCached)
}

func (u *update) nothing(ctx context.Context, l gravdb.List) error {
	u.out.Line("  [✗] List download failed: no cached list available")
	u.report.Failed++
	return u.rebuild.Failed(ctx, l)
}

func (u *update) parse(ctx context.Context, l gravdb.List, file string, status gravdb.Status, private bool) error {
	report, err := u.rebuild.Parse(ctx, l, file, status, private)
	for _, line := range strings.Split(report, "\n") {
		u.out.Line("%s", line)
	}
	return err
}
