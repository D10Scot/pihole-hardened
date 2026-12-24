package gravdb

import (
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
)

// TestEstimateIsAnUpperBound (R13): what the real parser stores, with both indexes, never exceeds the estimate. The
// lists are large enough that the pages and not the empty tables decide, and have the largest list id there is.
func TestEstimateIsAnUpperBound(t *testing.T) {
	t.Parallel()
	label := strings.Repeat("a", 47)
	long := func(n, length int) string {
		name := fmt.Sprintf("%06d.", n) + strings.Repeat(label+".", 6)
		return name[:length-4] + ".com"
	}
	hex := func(n int) string { return fmt.Sprintf("%x", n) }
	for name, c := range map[string]struct {
		lines int
		line  func(int) string
	}{
		"short names":    {200_000, func(n int) string { return hex(n) + ".de\n" }},
		"usual names":    {200_000, func(n int) string { return "tracker-" + hex(n) + ".example.com\n" }},
		"233 characters": {60_000, func(n int) string { return long(n, 233) + "\n" }},
		"243 characters": {60_000, func(n int) string { return long(n, 243) + "\n" }},
		"253 characters": {60_000, func(n int) string { return long(n, 253) + "\n" }},
		"255 characters": {60_000, func(n int) string { return long(n, 255) + "\n" }},
		"long ABP":       {60_000, func(n int) string { return "||" + long(n, 255) + "^\n" }},
		"short ABP":      {100_000, func(n int) string { return "||" + hex(n) + ".de^\n" }},
		"hosts lines": {40_000, func(n int) string {
			return fmt.Sprintf("0.0.0.0 a%x.de b%x.de c%x.de d%x.de # four\n", n, n, n, n)
		}},
		"padding":            {20_000, func(n int) string { return "# " + strings.Repeat("comment ", 20) + "\n" + hex(n) + ".de\n" }},
		"umlauts":            {100_000, func(n int) string { return "ü" + hex(n) + ".de\n" }},
		"umlaut labels":      {60_000, func(n int) string { return "ü" + hex(n) + ".é.ö.ä.å.ø.de\n" }},
		"square Co Ltd":      {60_000, func(n int) string { return "㍿" + hex(n) + ".de\n" }},
		"square kilometre":   {60_000, func(n int) string { return "㌖" + hex(n) + ".de\n" }},
		"many square words":  {30_000, func(n int) string { return strings.Repeat("㍿", 9) + hex(n) + ".㌖㌖㌖.de\n" }},
		"square ABP":         {30_000, func(n int) string { return "||㌖㌖㌖㌖" + hex(n) + ".de^\n" }},
		"labels of squares":  {30_000, func(n int) string { return "㍿" + hex(n) + ".㍿.㍿.㍿.㍿.㍿.㍿.de\n" }},
		"one-letter squares": {60_000, func(n int) string { return "ü.㍿" + hex(n) + ".de\n" }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, u, block, _ := twoLists(t)
			block.ID = math.MaxInt32
			mustSQL(t, u.db.tempPath(), fmt.Sprintf("INSERT INTO adlist (id, address) VALUES (%d, 'large id');", block.ID))
			var content strings.Builder
			for n := range c.lines {
				content.WriteString(c.line(n))
			}
			file := listFile(t, content.String())
			before, err := os.Stat(u.db.tempPath())
			if err != nil {
				t.Fatal(err)
			}
			counts, err := u.CheckList(bg, block, file, nil)
			if err != nil || counts.Names() == 0 {
				t.Fatalf("CheckList = %+v, %v", counts, err)
			}
			if _, err := u.Parse(bg, block, file, StatusUpdated, true); err != nil {
				t.Fatal(err)
			}
			mustSQL(t, u.db.tempPath(), "CREATE INDEX idx_gravity ON gravity (domain, adlist_id);")
			after, err := os.Stat(u.db.tempPath())
			if err != nil {
				t.Fatal(err)
			}
			growth := after.Size() - before.Size()
			t.Logf("%d names, file %d, growth %d, estimate %d (%.1f %%)", counts.Names(), content.Len(), growth,
				counts.Estimate, 100*float64(growth)/float64(counts.Estimate))
			if growth > counts.Estimate {
				t.Errorf("the database grew by %d, more than the estimate of %d", growth, counts.Estimate)
			}
		})
	}
}
