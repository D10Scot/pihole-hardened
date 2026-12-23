package gravdb

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	// Reserve is what has to stay free on the volume, for FTL's query database among others.
	Reserve = 100 << 20
	// MaxNames is the most names one list may add.
	MaxNames = 5_000_000
	// longestName is the longest entry the parser stores, plus a separator: an ABP exception, "@@||" and "^" around a
	// name of 255 bytes.
	longestName = 4 + 255 + 1 + 1
	// bytesPerName is the most a name costs on top of its text, in the table or in the index, which each hold it once.
	// A cell is the text and at most 16 bytes: its length (2), the rowid (4 while the database is under its limit), the
	// record header (4), an adlist_id of 4 and its pointer (2); an index cell also keeps the rowid as a value. A page
	// of 4096 bytes leaves less than one cell unused, which adds under 7.5 per cent of the longest, 20 bytes, and the
	// pages above the leaves under 2 bytes.
	bytesPerName = 40
)

// Variables so that tests can reach the limits with small files.
var (
	maxNames = MaxNames
	// maxDatabase is the largest indexed database a list may lead to.
	maxDatabase int64 = 1 << 30
)

// MaxEstimate is more than any list can cost: a recorded estimate above it cannot be true.
const MaxEstimate = 2 * MaxNames * (longestName + bytesPerName)

var (
	ErrNoSpace          = errors.New("not enough free space on the volume")
	ErrTooManyNames     = errors.New("the list has more names than allowed")
	ErrDatabaseTooLarge = errors.New("the list would make the database too large")
)

// CheckSpace fails if the reserve and extra bytes are not free. Call it before each list and while downloading.
func (d *DB) CheckSpace(extra uint64) error {
	free, err := d.free(d.dir)
	if err != nil {
		return err
	}
	if need := Reserve + extra; free < need {
		return fmt.Errorf("%w: %d MiB free, %d MiB needed", ErrNoSpace, free>>20, (need+1<<20-1)>>20)
	}
	return nil
}

// Estimate is an upper bound of what a list adds to the indexed database: size is that of its file, wide the number of
// words in it with a byte outside ASCII, and names what the parser accepts from it. A name is stored as written, in no
// more than the file holds, except an international one, which is stored as punycode and can be many times longer. No
// name is longer than the parser takes. All counts twice, for the table and the index. Every check and every
// reservation goes by this, so that what was reserved for is then accepted.
func Estimate(size int64, wide, names int) int64 {
	n := int64(min(names, MaxNames))
	text := min(size+longestName*int64(min(wide, MaxNames)), longestName*n)
	return 2 * (text + bytesPerName*n)
}

// FileEstimate is Estimate for a file on disk. It fails only if the file cannot be opened, in which case it cannot be
// parsed either. A file that cannot be read through is taken to hold only the longest names.
func FileEstimate(path string, names int) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	wide, err := wideWords(f)
	if err != nil {
		wide = MaxNames
	}
	return Estimate(info.Size(), wide, names), nil
}

// wideWords counts the words with a byte outside ASCII. It splits at least wherever the parser does, and counts words in
// comments too: both can only raise the number.
func wideWords(r io.Reader) (int, error) {
	in := bufio.NewReader(r)
	n, wide := 0, false
	for {
		c, err := in.ReadByte()
		if err == nil && c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			wide = wide || c >= 0x80
			continue
		}
		if wide {
			n, wide = n+1, false
		}
		if errors.Is(err, io.EOF) {
			return n, nil
		}
		if err != nil {
			return n, err
		}
	}
}

// fits holds a list of this estimate against the size limit and the free space. databaseBytes is the unindexed new
// database, which indexing doubles, and reserved what has to stay free of both for lists still to come.
func (d *DB) fits(databaseBytes, estimate int64, names int, reserved int64) error {
	if names > maxNames {
		return fmt.Errorf("%w: %d", ErrTooManyNames, names)
	}
	limit := maxDatabase
	if d.maxDatabase > 0 {
		limit = d.maxDatabase
	}
	if 2*databaseBytes+estimate+reserved > limit {
		return ErrDatabaseTooLarge
	}
	// Half of an estimate is table rows, and indexing takes twice the unindexed database on top of the database itself.
	return d.CheckSpace(uint64(2*databaseBytes + (estimate+reserved)/2*3))
}
