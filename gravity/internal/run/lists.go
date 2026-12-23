package run

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/D10Scot/pihole-hardened/gravity/internal/cache"
	"github.com/D10Scot/pihole-hardened/gravity/internal/fetch"
	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
)

// lists handles the lists one after another. Each ends in Parse or in Failed. An error ends the run.
func (u *update) lists(ctx context.Context, set gravdb.ListSet) error {
	downloads, cancel := limited(ctx, u.cfg.DownloadLimit)
	defer cancel()
	for _, l := range set.Lists {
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
		return fmt.Errorf("downloading a list: %w", gravdb.ErrNoSpace)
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
	return u.fallBack(ctx, l, have)
}

func (u *update) unchanged(ctx context.Context, l gravdb.List, have cached) error {
	u.out.Line("  [✓] Status: No changes detected")
	if _, ok, err := u.check(ctx, l, have.Path); err != nil || !ok {
		if err != nil {
			return err
		}
		return u.nothing(ctx, l)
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

// check runs the parser over a file without the database. A file that fails is not used; only the run being stopped
// is an error.
func (u *update) check(ctx context.Context, l gravdb.List, file string) (gravdb.Counts, bool, error) {
	counts, err := u.rebuild.CheckList(ctx, l, file)
	if ctx.Err() != nil {
		return counts, false, fmt.Errorf("the run was stopped: %w", ctx.Err())
	}
	if err != nil {
		u.out.Line("  [✗] The list cannot be used: %v", err)
		return counts, false, nil
	}
	return counts, true, nil
}

// modified is a new body: check it, parse it into the new database, and only then let it replace the copy.
func (u *update) modified(ctx context.Context, l gravdb.List, have cached, file string, res fetch.Result) error {
	u.out.Line("  [✓] Status: Retrieval successful")
	counts, ok, err := u.check(ctx, l, file)
	if err != nil {
		return err
	}
	if !ok {
		return u.fallBack(ctx, l, have)
	}
	// An empty reply must not push out a copy that still has names.
	if counts.Names() == 0 && have.ok {
		old, ok, err := u.check(ctx, l, have.Path)
		if err != nil {
			return err
		}
		if ok && old.Names() > 0 {
			u.out.Line("  [i] Received a list without any domain")
			return u.useCopy(ctx, l, have.Path)
		}
	}
	status := gravdb.StatusUpdated
	if have.ok && have.SHA256 == res.SHA256 {
		status = gravdb.StatusUnchanged
		u.out.Line("  [i] List stayed unchanged")
	} else {
		u.out.Line("  [i] List has been updated")
	}
	u.report.Downloaded++
	if err := u.parse(ctx, l, file, status, res.Private); err != nil {
		return err
	}
	if err := u.cache.Store(int64(l.ID), l.Address, file, res.ETag, res.LastModified); err != nil {
		u.out.Line("  [i] Warning: could not keep a copy of the list: %v", err)
	}
	return nil
}

// fallBack is a failed download: use the copy if it passes the parser, else the list has nothing.
func (u *update) fallBack(ctx context.Context, l gravdb.List, have cached) error {
	if have.ok {
		_, ok, err := u.check(ctx, l, have.Path)
		if err != nil {
			return err
		}
		if ok {
			return u.useCopy(ctx, l, have.Path)
		}
	}
	return u.nothing(ctx, l)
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
