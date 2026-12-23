package gravdb

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// ErrWouldEmptyBlocking is a run in which no block list gave a domain while the live database blocks some.
var ErrWouldEmptyBlocking = errors.New("no enabled block list gave any domain; the old database was kept")

// finishScript records the run and builds upstream's indexes. The counts are of distinct names, computed in SQL.
const finishScript = `INSERT OR REPLACE INTO info (property, value) VALUES ('updated', cast(strftime('%s', 'now') as int));
CREATE INDEX idx_gravity ON gravity (domain, adlist_id);
CREATE INDEX idx_antigravity ON antigravity (domain, adlist_id);
INSERT OR REPLACE INTO info (property, value)
  VALUES ('gravity_count', (SELECT COUNT(*) FROM (SELECT DISTINCT domain FROM gravity)));
INSERT OR REPLACE INTO info (property, value)
  VALUES ('antigravity_count', (SELECT COUNT(*) FROM (SELECT DISTINCT domain FROM antigravity)));
PRAGMA analysis_limit=1000;
ANALYZE;
`

// Allowed domains do not count: an allow list that still works blocks nothing.
const anyBlocked = "SELECT EXISTS (SELECT 1 FROM gravity);"

// Finish indexes the temporary database and refuses it unless it is sound and does not silently end all blocking.
func (u *Update) Finish(ctx context.Context) error {
	if !u.built {
		return errors.New("Finish called before Build")
	}
	d := u.db
	info, err := os.Stat(d.tempPath())
	if err != nil {
		return err
	}
	if err := d.CheckSpace(2 * uint64(info.Size())); err != nil {
		return err
	}
	if err := d.script(ctx, u.lock, d.tempPath(), finishScript); err != nil {
		return fmt.Errorf("indexing the new database: %w", err)
	}
	if err := u.verifyTemp(ctx); err != nil {
		return err
	}
	u.finished = true
	return nil
}

func (u *Update) verifyTemp(ctx context.Context) error {
	d := u.db
	clean, err := u.integrity(ctx, d.tempPath())
	if err != nil {
		return err
	}
	if !clean {
		return errors.New("the new database fails the integrity check; the old database was kept")
	}
	v, err := d.version(ctx, u.lock, d.tempPath())
	if err != nil {
		return err
	}
	if v != SchemaVersion {
		return fmt.Errorf("the new database has schema version %d, not %d", v, SchemaVersion)
	}
	return u.guardBlocking(ctx)
}

func (u *Update) guardBlocking(ctx context.Context) error {
	enabled, err := u.count(ctx, fmt.Sprintf("SELECT count(*) FROM vw_adlist WHERE type = %d;", Block))
	if err != nil || enabled == 0 {
		return err
	}
	found, err := u.count(ctx, anyBlocked)
	if err != nil || found != 0 {
		return err
	}
	// A live database that cannot be read counts as having domains.
	if !u.Damaged {
		out, err := u.db.query(ctx, u.lock, u.db.Path(), anyBlocked)
		if err == nil && out == "0" {
			return nil
		}
	}
	return ErrWouldEmptyBlocking
}

// Totals are the distinct names in the finished database.
type Totals struct{ Blocked, Allowed int }

// Totals reads the counts Finish stored.
func (u *Update) Totals(ctx context.Context) (Totals, error) {
	const q = "SELECT value FROM info WHERE property = '%s';"
	blocked, err := u.count(ctx, fmt.Sprintf(q, "gravity_count"))
	if err != nil {
		return Totals{}, err
	}
	allowed, err := u.count(ctx, fmt.Sprintf(q, "antigravity_count"))
	return Totals{Blocked: blocked, Allowed: allowed}, err
}
