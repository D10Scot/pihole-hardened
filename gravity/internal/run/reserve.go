package run

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"strings"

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

// estimate is what a copy costs, by gravdb's one measure: with the names the parser accepted when it was stored, else
// what the old database says the list had, else every word the parser might take for a name. A file that cannot be
// opened reserves nothing, for it cannot be used either.
func estimate(e cache.Entry, listed int) int64 {
	f, err := os.Open(e.Path)
	if err != nil {
		return 0
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0
	}
	names := e.Names
	if !e.Counted {
		if names = listed; names <= 0 {
			if names, err = countNames(f); err != nil {
				names = gravdb.MaxNames
			}
		}
	}
	return gravdb.Estimate(info.Size(), names)
}

// longestAddress is more than the text of any IP address.
const longestAddress = 64

// countNames bounds the names in a list from above, by the parser's own rules for what it skips: comment and header
// lines, everything from a "#" on, and IP addresses. A hosts line may hold several names. Lines may be of any length.
func countNames(r io.Reader) (int, error) {
	in := bufio.NewReader(r)
	n, length, lineStart, skip := 0, 0, true, false
	var word [longestAddress]byte
	for {
		c, err := in.ReadByte()
		end := err != nil || c == '\n'
		if lineStart && !end && strings.IndexByte("!#;[", c) >= 0 {
			skip = true
		}
		lineStart = end
		if !skip && !end && c != ' ' && c != '\t' && c != '\r' && c != '#' {
			if length < len(word) {
				word[length] = c
			}
			length++
			continue
		}
		if length > 0 && (length > len(word) || !isAddress(word[:length])) {
			n++
		}
		length = 0
		skip = !end && (skip || c == '#')
		if errors.Is(err, io.EOF) {
			return n, nil
		}
		if err != nil {
			return n, err
		}
	}
}

func isAddress(word []byte) bool {
	_, err := netip.ParseAddr(string(word))
	return err == nil
}
