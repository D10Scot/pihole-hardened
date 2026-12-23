package gravdb

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/D10Scot/pihole-hardened/gravity/internal/ftl"
)

// ListKind is the adlist type column.
type ListKind int

const (
	Block ListKind = 0
	Allow ListKind = 1
)

// parser is FTL's subcommand for the kind.
func (k ListKind) parser() string {
	if k == Allow {
		return "antigravity"
	}
	return "gravity"
}

// Status is the adlist status column, as upstream uses it.
type Status int

const (
	StatusUpdated   Status = 1
	StatusUnchanged Status = 2
	StatusCached    Status = 3 // the download failed and the cached copy was used
	StatusFailed    Status = 4 // the download failed and there is no copy
)

// List is one enabled list whose values passed the checks.
type List struct {
	ID      int32
	Kind    ListKind
	Address string
}

// Rejected is a row that will not be downloaded. Its fields are from the database: print them through ftl.Sanitize.
type Rejected struct {
	ID     int64
	Reason string
}

// ListSet is the enabled lists of this run.
type ListSet struct {
	Lists    []List
	Rejected []Rejected
	// Excess is how many enabled lists are over MaxLists. They count as failed.
	Excess int
	// Over are those of the excess lists whose values passed the checks: still enabled, so their cached copies are
	// still wanted.
	Over []List
}

const (
	// MaxLists is the most enabled lists one run handles.
	MaxLists   = 1000
	maxAddress = 4096
	// listOutput holds MaxLists rows of the longest address, in hex.
	listOutput = MaxLists * (2*maxAddress + 64)
)

// listQuery never returns text from the database except in hex, so no content can make up a row or a field.
var listColumns = fmt.Sprintf(`SELECT id, CASE WHEN typeof(type) = 'integer' THEN type ELSE -1 END,
  CASE WHEN length(CAST(address AS BLOB)) <= %d THEN hex(address) ELSE 'long' END
  FROM vw_adlist`, maxAddress)

// listPage reads the next MaxLists rows, those with an id above after when that is not nil.
func (u *Update) listPage(ctx context.Context, after *int64) ([]string, error) {
	where := ""
	if after != nil {
		where = fmt.Sprintf(" WHERE id > %d", *after)
	}
	query := fmt.Sprintf("%s%s ORDER BY id LIMIT %d;", listColumns, where, MaxLists)
	res, err := u.db.shell(ctx, u.lock, u.db.tempPath(), listOutput, query)
	if err != nil {
		return nil, fmt.Errorf("reading the lists: %w", err)
	}
	return strings.FieldsFunc(res.Stdout, func(r rune) bool { return r == '\n' }), nil
}

// Lists reads the enabled lists from the temporary database and marks those that will not be handled as failed.
func (u *Update) Lists(ctx context.Context) (ListSet, error) {
	var set ListSet
	rows, err := u.listPage(ctx, nil)
	if err != nil {
		return set, err
	}
	total, err := u.count(ctx, "SELECT count(*) FROM vw_adlist;")
	if err != nil {
		return set, err
	}
	var lastID int64
	for _, row := range rows {
		list, rejected, err := parseRow(row)
		if err != nil {
			return set, err
		}
		if rejected != nil {
			lastID = rejected.ID
			set.Rejected = append(set.Rejected, *rejected)
			if err := u.markFailed(ctx, fmt.Sprintf("id = %d", rejected.ID)); err != nil {
				return set, err
			}
			continue
		}
		lastID = int64(list.ID)
		set.Lists = append(set.Lists, list)
	}
	if set.Excess = total - len(rows); set.Excess <= 0 {
		return set, nil
	}
	if set.Over, err = u.listsAbove(ctx, lastID); err != nil {
		return set, err
	}
	return set, u.markFailed(ctx, fmt.Sprintf("enabled = 1 AND id > %d", lastID))
}

// listsAbove reads, a page at a time, the valid lists with an id above after.
func (u *Update) listsAbove(ctx context.Context, after int64) ([]List, error) {
	var lists []List
	for {
		rows, err := u.listPage(ctx, &after)
		if err != nil || len(rows) == 0 {
			return lists, err
		}
		for _, row := range rows {
			list, rejected, err := parseRow(row)
			switch {
			case err != nil:
				return nil, err
			case rejected != nil:
				after = rejected.ID
			default:
				after = int64(list.ID)
				lists = append(lists, list)
			}
		}
	}
}

// parseRow turns one "id|type|hex(address)" row into a list or a rejection. The id is checked to be a number before
// the caller puts it into SQL.
func parseRow(row string) (List, *Rejected, error) {
	fields := strings.Split(row, "|")
	if len(fields) != 3 {
		return List{}, nil, errors.New("unexpected row while reading the lists")
	}
	id, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return List{}, nil, errors.New("unexpected list id while reading the lists")
	}
	reject := func(reason string) (List, *Rejected, error) {
		return List{}, &Rejected{ID: id, Reason: reason}, nil
	}
	// FTL's parser reads the id with atoi, so anything larger would file the names under another list.
	if id < 1 || id > math.MaxInt32 {
		return reject("the list id is out of range")
	}
	kind, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || (kind != int64(Block) && kind != int64(Allow)) {
		return reject("the list type is neither block nor allow")
	}
	if fields[2] == "long" {
		return reject("the address is too long")
	}
	address, err := hex.DecodeString(fields[2])
	if err != nil {
		return List{}, nil, errors.New("unexpected address while reading the lists")
	}
	bad := func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }
	if len(address) == 0 || !utf8.Valid(address) || strings.ContainsFunc(string(address), bad) {
		return reject("the address is empty or has control characters or spaces")
	}
	return List{ID: int32(id), Kind: ListKind(kind), Address: string(address)}, nil, nil
}

func (u *Update) count(ctx context.Context, sql string) (int, error) {
	out, err := u.db.query(ctx, u.lock, u.db.tempPath(), sql)
	if err != nil {
		return 0, fmt.Errorf("reading the new database: %w", err)
	}
	n, err := strconv.Atoi(out)
	if err != nil {
		return 0, errors.New("unexpected count from the new database")
	}
	return n, nil
}

// markFailed takes a condition built from a checked integer and constants.
func (u *Update) markFailed(ctx context.Context, where string) error {
	sql := fmt.Sprintf("UPDATE adlist SET status = %d, number = 0, invalid_domains = 0 WHERE %s;", StatusFailed, where)
	if err := u.db.script(ctx, u.lock, u.db.tempPath(), sql); err != nil {
		return fmt.Errorf("recording a failed list: %w", err)
	}
	return nil
}

// Failed records a list that has nothing to parse: status 4, no domains.
func (u *Update) Failed(ctx context.Context, l List) error {
	return u.markFailed(ctx, fmt.Sprintf("id = %d", l.ID))
}

// Counts is what FTL's parser finds in a file.
type Counts struct {
	Exact, ABP, Invalid int
	// Estimate is what the list is taken to add to the indexed database, by the measure of Estimate.
	Estimate int64
}

// Names is how many rows the file would add.
func (c Counts) Names() int { return c.Exact + c.ABP }

var summary = regexp.MustCompile(`Parsed (\d+) exact domains and (\d+) ABP-style domains ` +
	`\((?:block|allow)ing, ignored (\d+) non-domain entries\)\n$`)

// CheckList runs FTL's parser over a file without a database. An error means this file must not be used: it crashed
// or failed the parser, or is too large. It does not abort the run.
func (u *Update) CheckList(ctx context.Context, l List, file string, reserved int64) (Counts, error) {
	if _, err := regularFile(file); err != nil {
		return Counts{}, err
	}
	// The parser prints a line for every name it rejects; only the last line matters.
	res, err := u.db.run(ctx, u.lock, ftl.Command{
		Args: []string{l.Kind.parser(), "checkList", file}, MaxStdout: 4096, Tail: true,
	})
	if err != nil {
		return Counts{}, fmt.Errorf("checking the list: %w", err)
	}
	m := summary.FindStringSubmatch(res.Stdout)
	if m == nil {
		return Counts{}, errors.New("checking the list: FTL printed no summary")
	}
	var n [3]int
	for i := range n {
		if n[i], err = strconv.Atoi(m[i+1]); err != nil {
			return Counts{}, fmt.Errorf("checking the list: %w", err)
		}
	}
	c := Counts{Exact: n[0], ABP: n[1], Invalid: n[2]}
	database, err := os.Stat(u.db.tempPath())
	if err != nil {
		return c, err
	}
	if c.Estimate, err = FileEstimate(file, c.Names()); err != nil {
		return c, err
	}
	return c, u.db.fits(database.Size(), c.Estimate, c.Names(), reserved)
}

// Source names the list to the parser. The real address is never passed: it may hold credentials.
func source(private bool) string {
	if private {
		return "file:list" // also stops FTL from echoing the lines it rejects
	}
	return "https://list"
}

// Parse adds a checked file to the temporary database and returns the parser's report, sanitised.
//
// The status goes in first, because the parser sets date_updated only for an updated list. Any error must abort the
// run: the parser writes without a journal, so the database cannot be trusted after a failure.
func (u *Update) Parse(ctx context.Context, l List, file string, status Status, private bool) (string, error) {
	if status < StatusUpdated || status > StatusCached {
		return "", fmt.Errorf("status %d is not one of a parsed list", status)
	}
	if err := u.db.CheckSpace(0); err != nil {
		return "", err
	}
	if _, err := regularFile(u.db.tempPath()); err != nil {
		return "", err
	}
	sql := fmt.Sprintf("UPDATE adlist SET status = %d WHERE id = %d;", status, l.ID)
	if err := u.db.script(ctx, u.lock, u.db.tempPath(), sql); err != nil {
		return "", fmt.Errorf("recording the list status: %w", err)
	}
	res, err := u.db.run(ctx, u.lock, ftl.Command{Args: []string{
		l.Kind.parser(), "parseList", file, u.db.tempPath(), strconv.Itoa(int(l.ID)), source(private),
	}})
	if err != nil {
		return ftl.Sanitize(res.Stdout), fmt.Errorf("adding the list to the database: %w", err)
	}
	return ftl.Sanitize(res.Stdout), nil
}
