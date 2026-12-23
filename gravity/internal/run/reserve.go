package run

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/netip"
	"os"
	"strings"

	"github.com/D10Scot/pihole-hardened/gravity/internal/cache"
	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
)

// bytesPerListedName bounds the file bytes counted for one name, so that a copy padded with rejected text does not
// reserve room for the padding. Real lists have 20 to 40.
const bytesPerListedName = 64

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

// estimate is what a copy is taken to add to the database: by the names the parser accepted when it was stored, else by
// what the old database says the list had, else by the words in the file, which is never too few.
func estimate(e cache.Entry, listed int) int64 {
	info, err := os.Stat(e.Path)
	if err != nil {
		return 0
	}
	names := e.Names
	if !e.Counted {
		if names = listed; names <= 0 {
			names = namesInFile(e.Path)
		}
	}
	names = min(names, gravdb.MaxNames)
	return gravdb.Estimate(min(info.Size(), int64(names)*bytesPerListedName), names)
}

// namesInFile is zero for a file that cannot be read, which cannot be used either.
func namesInFile(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	names, err := countNames(f)
	if err != nil {
		return 0
	}
	return names
}

// countNames bounds the names in a list from above, by the parser's own rules for what it skips: comment and header
// lines, everything from a "#" on, and IP addresses. A hosts line may hold several names.
func countNames(r io.Reader) (int, error) {
	n := 0
	lines := bufio.NewScanner(r)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		line := lines.Bytes()
		if len(line) == 0 || strings.IndexByte("!#;[", line[0]) >= 0 {
			continue
		}
		line, _, _ = bytes.Cut(line, []byte{'#'})
		for _, word := range bytes.Fields(line) {
			if _, err := netip.ParseAddr(string(word)); err != nil {
				n++
			}
		}
	}
	return n, lines.Err()
}
