package run

import (
	"context"
	"io"
	"os"

	"github.com/D10Scot/pihole-hardened/gravity/internal/cache"
	"github.com/D10Scot/pihole-hardened/gravity/internal/fetch"
	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
)

// The interfaces are the parts of the other packages that a run uses, so that the order of its steps can be tested
// without them.

// Lock is the run lock.
type Lock interface{ Close() error }

// Database is gravdb.DB.
type Database interface {
	Lock() (Lock, error)
	Create(context.Context, Lock) (bool, error)
	Recover(context.Context, Lock) (Rebuild, error)
	CheckSpace(extra uint64) error
}

// Rebuild is gravdb.Update.
type Rebuild interface {
	Build(context.Context) error
	Restored() *gravdb.Restore
	Lists(context.Context) (gravdb.ListSet, error)
	// OverLimit are the enabled lists that Lists left out for being over gravdb.MaxLists, as far as they are known.
	OverLimit(gravdb.ListSet) []gravdb.List
	CheckList(context.Context, gravdb.List, string) (gravdb.Counts, error)
	Parse(context.Context, gravdb.List, string, gravdb.Status, bool) (string, error)
	Failed(context.Context, gravdb.List) error
	Finish(context.Context) error
	Totals(context.Context) (gravdb.Totals, error)
	Swap(context.Context) (gravdb.SwapResult, error)
	Discard(context.Context) error
}

// Cache is cache.Cache.
type Cache interface {
	Load(id int64, address string) (cache.Entry, error)
	NewTemp(id int64) (*os.File, error)
	Store(id int64, address, tempPath, etag, lastModified string) error
	Prune(enabled map[int64]string) error
	RemoveUnfinished() error
}

// Fetcher is fetch.Client.
type Fetcher interface {
	Fetch(context.Context, string, fetch.Validators, io.Writer, func() error) (fetch.Result, error)
}

// Gravity adapts a gravdb.DB to Database.
func Gravity(db *gravdb.DB) Database { return gravity{db} }

type gravity struct{ *gravdb.DB }

func (g gravity) Lock() (Lock, error) {
	l, err := g.DB.Lock()
	if err != nil {
		return nil, err // not a nil *gravdb.Lock inside a non-nil Lock
	}
	return l, nil
}

func (g gravity) Create(ctx context.Context, l Lock) (bool, error) {
	return g.DB.Create(ctx, l.(*gravdb.Lock))
}

func (g gravity) Recover(ctx context.Context, l Lock) (Rebuild, error) {
	u, err := g.DB.Recover(ctx, l.(*gravdb.Lock))
	if err != nil {
		return nil, err
	}
	return rebuild{u}, nil
}

type rebuild struct{ *gravdb.Update }

// gravdb only counts these lists so far.
func (r rebuild) OverLimit(gravdb.ListSet) []gravdb.List { return nil }

func (r rebuild) Restored() *gravdb.Restore { return r.Update.Restored }
