package gravdb

import (
	"maps"
	"path/filepath"
	"testing"
)

// Only what is a count comes back, capped; anything else in the column is as if there were none.
func TestNumbers(t *testing.T) {
	dir := userDir(t)
	mustSQL(t, filepath.Join(dir, "gravity.db"), "UPDATE adlist SET number = 12 WHERE id = (SELECT min(id) FROM adlist);"+
		"UPDATE adlist SET number = 900000000 WHERE id = (SELECT max(id) FROM adlist);"+
		"INSERT INTO adlist (id, address, number) VALUES (103, 'c', 'many'), (104, 'd', -5), (105, 'e', 0), (106, 'f', 12.5);"+
		"INSERT INTO adlist (id, address, number, enabled) VALUES (107, 'g', 3, 0);")
	u := built(t, newDB(t, dir))
	got, err := u.Numbers(bg)
	if err != nil || !maps.Equal(got, map[int32]int{1: 12, 2: MaxNames}) {
		t.Errorf("Numbers = %v, %v", got, err)
	}
}
