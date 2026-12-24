package gravdb

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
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

// Fresh is what admitting newly downloaded content takes into account. A cached copy has none of it.
type Fresh struct {
	// Reserved is what the lists still to come take of the database.
	Reserved int64
	// Replaced is the size of the cached copy that the content takes the place of, or zero.
	Replaced int64
}

// volume is what the space rules go by, all in bytes.
type volume struct {
	free     int64 // on the volume now, with the new database and the download on it
	database int64 // the new database so far, not yet indexed
	backup   int64 // one backup: the new database before any list
	live     int64 // the database in use, which the swap frees
}

// room is the space rules for admitting one list: nil if the volume has room for it.
func room(v volume, estimate int64, fresh *Fresh) error {
	reserved := int64(0)
	if fresh != nil {
		reserved = fresh.Reserved
	}
	// This run: half of an estimate is table rows, and indexing takes twice the unindexed database on top of it.
	thisRun := Reserve + 2*v.database + (estimate+reserved)/2*3
	if v.free < thisRun {
		return noSpace(v.free, thisRun)
	}
	// A copy fitted when it was stored, and is not held to what comes after.
	if fresh == nil {
		return nil
	}
	// The next run, with this content in the live file, has to fit too, or growth accepted now would stop every later
	// run. The new database grows to its indexed size, the live one goes, and so does the copy that is replaced.
	projected := 2*v.database + estimate + reserved
	nextStart := v.free - (projected - v.database) + v.live + fresh.Replaced
	// It takes the reserve, the whole of its database at its peak, and every backup the rotation still may add.
	nextRun := Reserve + projected/2*3 + backupCount*v.backup
	if nextStart < nextRun {
		return fmt.Errorf("for the next run: %w", noSpace(nextStart, nextRun))
	}
	return nil
}

func noSpace(free, need int64) error {
	return fmt.Errorf("%w: %d MiB free, %d MiB needed", ErrNoSpace, max(free, 0)>>20, (need+1<<20-1)>>20)
}

// fits holds a list of this estimate against the size limit and the space on the volume.
func (d *DB) fits(v volume, estimate int64, names int, fresh *Fresh) error {
	if names > maxNames {
		return fmt.Errorf("%w: %d", ErrTooManyNames, names)
	}
	limit := maxDatabase
	if d.maxDatabase > 0 {
		limit = d.maxDatabase
	}
	projected := 2*v.database + estimate
	if fresh != nil {
		projected += fresh.Reserved
	}
	if projected > limit {
		return ErrDatabaseTooLarge
	}
	return room(v, estimate, fresh)
}

// volume measures what fits and room go by.
func (u *Update) volume() (volume, error) {
	database, err := os.Stat(u.db.tempPath())
	if err != nil {
		return volume{}, err
	}
	free, err := u.db.free(u.db.dir)
	if err != nil {
		return volume{}, err
	}
	v := volume{free: int64(min(free, math.MaxInt64/2)), database: database.Size(), backup: u.bare}
	// A damaged file that a backup replaces is kept beside it, so the swap frees nothing.
	if u.Restored == nil {
		live, err := os.Stat(u.db.Path())
		if err != nil {
			return volume{}, err
		}
		v.live = live.Size()
	}
	return v, nil
}
