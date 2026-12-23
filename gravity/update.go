package main

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/cache"
	"github.com/D10Scot/pihole-hardened/gravity/internal/fetch"
	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
	"github.com/D10Scot/pihole-hardened/gravity/internal/run"
)

type updateOptions struct {
	force          bool
	run, downloads time.Duration
	// list is the limit for one download.
	list     time.Duration
	swapping func(bool)
}

func (a *app) database() (*gravdb.DB, error) {
	return gravdb.New(gravdb.Config{Dir: a.dir, FTL: a.runner(), SQL: a.sql})
}

// update is one run with everything it needs. An error of the run itself has been printed; one that kept it from
// starting has not.
func (a *app) update(ctx context.Context, o updateOptions) (run.Report, error) {
	if err := a.checkDatabasePath(ctx); err != nil {
		return run.Report{}, a.cannotStart(err)
	}
	db, err := a.database()
	if err != nil {
		return run.Report{}, a.cannotStart(err)
	}
	client, err := a.downloader(ctx, o.list)
	if err != nil {
		return run.Report{}, a.cannotStart(err)
	}
	return run.Update(ctx, run.Config{
		DB:        run.Gravity(db),
		OpenCache: a.openCache,
		Fetcher:   client,
		Out:       a.out,
		Force:     o.force,
		RunLimit:  o.run, DownloadLimit: o.downloads,
		Swapping: o.swapping, CheckLimit: a.timing.check,
	})
}

// cannotStart prints an error from before the run, which the run itself has had no chance to print.
func (a *app) cannotStart(err error) error {
	a.out.Line("  [✗] %v", err)
	return err
}

func (a *app) openCache() (run.Cache, error) {
	c, err := cache.Open(filepath.Join(a.dir, "listsCache"))
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (a *app) downloader(ctx context.Context, perList time.Duration) (*fetch.Client, error) {
	client, err := fetch.New(fetch.Config{
		Policy:           a.policy,
		Resolver:         net.DefaultResolver,
		FallbackResolver: a.fallbackResolver(ctx),
		Limits:           fetch.Limits{ListTimeout: perList},
		AllowHTTPHosts:   strings.Split(a.env("PIHOLE_GRAVITY_ALLOW_HTTP_HOSTS"), ","),
	})
	if err != nil {
		return nil, fmt.Errorf("setting up downloads: %w", err)
	}
	return client, nil
}

// fallbackResolver is the first upstream of the DNS server, for a list host that the system resolver does not lead to,
// for example one that a list itself blocks. It returns nil, and says so, if there is none that can be asked.
func (a *app) fallbackResolver(ctx context.Context) fetch.Resolver {
	server, err := a.firstUpstream(ctx)
	if err == nil {
		var resolver fetch.Resolver
		if resolver, err = fetch.UpstreamResolver(server); err == nil {
			return resolver
		}
	}
	a.out.Line("  [i] No fallback DNS server for list hosts: %v", err)
	return nil
}
