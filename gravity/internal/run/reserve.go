package run

import (
	"bufio"
	"bytes"
	"io"
	"net/netip"
	"os"
	"strings"

	"github.com/D10Scot/pihole-hardened/gravity/internal/gravdb"
)

// reservations is, for each list, the room the cached copies of the lists after it will take in the database. New
// content must leave it free: the size limit is shared, and a list that grew would otherwise push out the lists that
// follow it.
func (u *update) reservations(lists []gravdb.List) []int64 {
	after := make([]int64, len(lists))
	var sum int64
	for i := len(lists) - 1; i >= 0; i-- {
		after[i] = sum
		if e, err := u.cache.Load(int64(lists[i].ID), lists[i].Address); err == nil {
			sum += estimate(e.Path)
		}
	}
	return after
}

// estimate is what a file may add to the database, never less than the parser will make of it. A file that cannot be
// read reserves nothing: it cannot be used either.
func estimate(path string) int64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0
	}
	names, err := countNames(f)
	if err != nil {
		// A name and what separates it from the next are two bytes at least.
		names = int(info.Size()/2) + 1
	}
	return gravdb.Estimate(info.Size(), names)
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
