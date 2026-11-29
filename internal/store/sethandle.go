package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// SetBuddyHandle sets buddy id's handle together with the check state that
// verified it, replacing any earlier handle and its state, in one
// transaction. c.BuddyID is ignored. An empty handle removes the handle and
// its check state (c must then be nil). The buddy's key is never touched.
func (s *Store) SetBuddyHandle(ctx context.Context, id int64, handle string, c *HandleCheck) error {
	switch {
	case handle == "" && c != nil:
		return errors.New("store: a handle check needs a handle")
	case handle != "" && c == nil:
		return errors.New("store: a new handle needs the check that verified it")
	}
	if c != nil {
		if err := c.check(); err != nil {
			return err
		}
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE buddies SET handle = ? WHERE id = ?", nullString(handle), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM handle_checks WHERE buddy_id = ?", id); err != nil {
			return err
		}
		if c == nil {
			return nil
		}
		cc := *c
		cc.BuddyID = id
		_, err = tx.ExecContext(ctx, upsertHandleCheck, cc.args()...)
		return err
	})
}

// ScheduleHandleCheck makes buddy id's handle check due at at, unless it is
// due sooner already. It changes nothing for a buddy whose handle was never
// checked (no state: due at once anyway) or that has no handle.
func (s *Store) ScheduleHandleCheck(ctx context.Context, id int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE handle_checks SET next_check = ? WHERE buddy_id = ? AND next_check > ?",
		at.UnixMilli(), id, at.UnixMilli())
	return err
}
