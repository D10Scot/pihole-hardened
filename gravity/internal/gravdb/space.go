package gravdb

import (
	"errors"
	"fmt"
)

const (
	// Reserve is what has to stay free on the volume, for FTL's query database among others.
	Reserve = 100 << 20
	// MaxNames is the most names one list may add.
	MaxNames = 5_000_000
	// bytesPerName is what a row costs on top of the name's own text.
	bytesPerName = 12
)

// Variables so that tests can reach the limits with small files.
var (
	maxNames = MaxNames
	// maxDatabase is the largest indexed database a list may lead to.
	maxDatabase int64 = 1 << 30
)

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

// Estimate is how much a list of this size is taken to add to the indexed database. Indexing about doubles what a
// list adds.
func Estimate(listBytes int64, names int) int64 { return 2 * (listBytes + bytesPerName*int64(names)) }

// fits estimates the indexed database after adding a list, which doubles what is there already too. reserved is what
// has to stay free of it for lists still to come.
func fits(databaseBytes, listBytes int64, names int, reserved int64) error {
	if names > maxNames {
		return fmt.Errorf("%w: %d", ErrTooManyNames, names)
	}
	if 2*databaseBytes+Estimate(listBytes, names)+reserved > maxDatabase {
		return ErrDatabaseTooLarge
	}
	return nil
}
