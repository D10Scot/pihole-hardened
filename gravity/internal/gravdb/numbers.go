package gravdb

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// Numbers is, for the enabled lists, how many names the live database had from each, where it says so. It is for
// lists whose copy has no count of its own, and must be read before the lists are parsed, which overwrites it.
func (u *Update) Numbers(ctx context.Context) (map[int32]int, error) {
	query := fmt.Sprintf("SELECT id || ':' || min(number, %d) FROM adlist WHERE enabled = 1 "+
		"AND typeof(number) = 'integer' AND number > 0 AND id BETWEEN 1 AND 2147483647 ORDER BY id LIMIT %d;",
		MaxNames, MaxLists)
	res, err := u.db.shell(ctx, u.lock, u.db.tempPath(), MaxLists*32, query)
	if err != nil {
		return nil, fmt.Errorf("reading the lists' sizes: %w", err)
	}
	numbers := map[int32]int{}
	for _, row := range strings.Fields(res.Stdout) {
		id, number, _ := strings.Cut(row, ":")
		i, errID := strconv.ParseInt(id, 10, 32)
		n, errNumber := strconv.Atoi(number)
		if errID == nil && errNumber == nil {
			numbers[int32(i)] = n
		}
	}
	return numbers, nil
}
