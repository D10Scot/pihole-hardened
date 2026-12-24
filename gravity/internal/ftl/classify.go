package ftl

import (
	"errors"
	"regexp"
	"strings"
)

// ErrorKind is what an SQLite shell failure says about the database.
type ErrorKind int

const (
	// KindUnknown is everything not listed below. It never means that a database is damaged.
	KindUnknown ErrorKind = iota
	KindBusy
	KindIO
	KindFull
	KindNoMemory
	KindCorrupt
	KindNotADB
)

// Damaged reports whether SQLite said the file itself is bad.
func (k ErrorKind) Damaged() bool { return k == KindCorrupt || k == KindNotADB }

// Transient reports a condition that may pass and says nothing about the database, so a run has to stop.
func (k ErrorKind) Transient() bool {
	return k == KindBusy || k == KindIO || k == KindFull || k == KindNoMemory
}

// KindOf is the kind of err, or KindUnknown if err did not come from a child that exited.
func KindOf(err error) ErrorKind {
	var exit *ExitError
	if errors.As(err, &exit) {
		return exit.Kind
	}
	return KindUnknown
}

// errorLine matches the shell's error reports. Prepare errors end in the result code; step errors do not.
var errorLine = regexp.MustCompile(`^(?:Parse error|Runtime error|Error)` +
	`(?: near line \d+| in \d+(?:st|nd|rd|th) command line argument)?: (?:stepping, )?(.*?)(?: \(\d+\))?$`)

// openError is the report for a file that cannot be opened at all.
var openError = regexp.MustCompile(`^Error: unable to open database ".*": (.*)$`)

// messages are matched whole. Messages carry text chosen by the database ("UNIQUE constraint failed: t.x"), so a
// substring match would let its content pick the class.
var messages = map[string]ErrorKind{
	"database is locked":               KindBusy,
	"database table is locked":         KindBusy,
	"disk I/O error":                   KindIO,
	"database or disk is full":         KindFull,
	"out of memory":                    KindNoMemory,
	"database disk image is malformed": KindCorrupt,
	"file is not a database":           KindNotADB,
}

// malformedSchema is the other wording of SQLITE_CORRUPT; it names the broken object.
var malformedSchema = regexp.MustCompile(`^malformed database schema \(.*\)`)

// Classify reads a shell's stderr. A transient condition anywhere wins. Otherwise the first report decides, because
// what follows a first failure is its consequence.
func Classify(stderr string) ErrorKind {
	first, seen := KindUnknown, false
	for _, line := range strings.Split(stderr, "\n") {
		kind, isReport := classifyLine(line)
		if !isReport {
			continue
		}
		if kind.Transient() {
			return kind
		}
		if !seen {
			first, seen = kind, true
		}
	}
	return first
}

func classifyLine(line string) (ErrorKind, bool) {
	var msg string
	if m := openError.FindStringSubmatch(line); m != nil {
		msg = m[1]
	} else if m := errorLine.FindStringSubmatch(line); m != nil {
		msg = m[1]
	} else {
		return KindUnknown, false
	}
	if malformedSchema.MatchString(msg) {
		return KindCorrupt, true
	}
	return messages[msg], true
}
