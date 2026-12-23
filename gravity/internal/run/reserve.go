package run

import (
	"context"

	"github.com/D10Scot/pihole-hardened/gravity/internal/cache"
	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
)

// reservations is, for each list, the room the cached copies of the lists after it are taken to need in the database.
// Newly downloaded content must leave it free: the size limit is shared, and a list that grew would otherwise push out
// the lists that follow it.
func (u *update) reservations(ctx context.Context, lists []gravdb.List) []int64 {
	numbers, err := u.rebuild.Numbers(ctx)
	if err != nil {
		u.out.Line("  [i] Warning: %v", err)
	}
	after := make([]int64, len(lists))
	var sum int64
	for i := len(lists) - 1; i >= 0; i-- {
		after[i] = sum
		if e, err := u.cache.Load(int64(lists[i].ID), lists[i].Address); err == nil {
			sum += estimate(e, numbers[lists[i].ID])
		}
	}
	return after
}

// estimate is what a copy costs: as recorded when it was stored, else from its file and what the old database says the
// list had, else with the most names a list may have. A file that cannot be opened reserves nothing, for it cannot be
// used either.
func estimate(e cache.Entry, listed int) int64 {
	if e.Recorded {
		return min(max(e.Estimate, 0), gravdb.MaxEstimate)
	}
	if listed <= 0 {
		listed = gravdb.MaxNames
	}
	cost, err := gravdb.FileEstimate(e.Path, listed)
	if err != nil {
		return 0
	}
	return cost
}
