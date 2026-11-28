package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/aghman/openaim/internal/frame"
)

// Our presence key and its rotation (design §5.1, §5.4).
//
// The presence key is a symmetric secret shared with every accepted buddy,
// so unlike the identity seed it lives here, in meta. It is rotated when a
// buddy who holds it leaves (removed or blocked): the removal and a "rotation
// due" mark are written in one transaction, and the rotation itself (the new
// key and a BUDDY_ACCEPT carrying it, sealed into every remaining accepted
// buddy's outbox) in another, which clears the mark. A crash between the two
// leaves the mark set, and the daemon rotates when it next opens.

const (
	// MetaPresenceKey is the meta key holding our 32-byte presence key.
	MetaPresenceKey = "presence_key"
	// metaPresenceRotateDue is set while a rotation is owed.
	metaPresenceRotateDue = "presence_rotate_due"
)

// PresenceKey returns our presence key, or ErrNotFound if none was made.
func (s *Store) PresenceKey(ctx context.Context) ([]byte, error) {
	v, err := s.Meta(ctx, MetaPresenceKey)
	if err != nil {
		return nil, err
	}
	if len(v) != 32 {
		return nil, fmt.Errorf("store: presence key of %d bytes", len(v))
	}
	return v, nil
}

// SetPresenceKey stores our first presence key. Rotations go through
// RotatePresenceKey.
func (s *Store) SetPresenceKey(ctx context.Context, k []byte) error {
	if len(k) != 32 {
		return fmt.Errorf("store: presence key of %d bytes", len(k))
	}
	return s.SetMeta(ctx, MetaPresenceKey, k)
}

// PresenceRotationDue reports whether a rotation is owed: a buddy who held
// the key left, and the rotation hasn't been stored yet.
func (s *Store) PresenceRotationDue(ctx context.Context) (bool, error) {
	_, err := s.Meta(ctx, metaPresenceRotateDue)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func markRotationDue(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO meta (key, value) VALUES (?, x'01') ON CONFLICT (key) DO NOTHING", metaPresenceRotateDue)
	return err
}

// BuddyMessage is a message queued to a buddy.
type BuddyMessage struct {
	Buddy Buddy
	Out   *Outgoing
}

// BuddySealFunc seals a message to buddy b once it has been given its seq.
type BuddySealFunc func(b Buddy, seq uint64) (*frame.Sealed, frame.ContentType, error)

// RotatePresenceKey replaces our presence key with k and seals a message
// carrying it (seal is called once per buddy) into the outbox of every
// accepted buddy, superseding their earlier queued messages of that content
// type as EnqueueReplacing does. All in one transaction, which also clears
// the rotation-due mark. It returns the queued messages.
func (s *Store) RotatePresenceKey(ctx context.Context, k []byte, seal BuddySealFunc) ([]BuddyMessage, error) {
	if len(k) != 32 {
		return nil, fmt.Errorf("store: presence key of %d bytes", len(k))
	}
	var out []BuddyMessage
	err := s.tx(ctx, func(tx *sql.Tx) error {
		out = out[:0]
		rows, err := tx.QueryContext(ctx, "SELECT "+buddyCols+" FROM buddies WHERE state = 'accepted' ORDER BY id")
		if err != nil {
			return err
		}
		var to []Buddy
		for rows.Next() {
			b, err := scanBuddy(rows)
			if err != nil {
				rows.Close()
				return err
			}
			to = append(to, b)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
			MetaPresenceKey, k); err != nil {
			return err
		}
		for _, b := range to {
			o, err := enqueueTx(ctx, tx, b.ID, func(seq uint64) (*frame.Sealed, frame.ContentType, error) { return seal(b, seq) }, true)
			if err != nil {
				return err
			}
			out = append(out, BuddyMessage{Buddy: b, Out: o})
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM meta WHERE key = ?", metaPresenceRotateDue)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ClearPresenceRotationDue drops the rotation-due mark without rotating
// (there was no key to rotate).
func (s *Store) ClearPresenceRotationDue(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM meta WHERE key = ?", metaPresenceRotateDue)
	return err
}

// blockTx blocks buddy id inside tx, remembering the state it was in
// (blocked_from), and abandons our unanswered requests to it. With rotate it also marks a presence key rotation due. It returns the
// state before; blocking a blocked buddy changes nothing.
func blockTx(ctx context.Context, tx *sql.Tx, id int64, rotate bool) (BuddyState, error) {
	var st BuddyState
	err := tx.QueryRowContext(ctx, "SELECT state FROM buddies WHERE id = ?", id).Scan(&st)
	if errors.Is(err, sql.ErrNoRows) {
		return st, ErrNotFound
	} else if err != nil {
		return st, err
	}
	if st == Blocked {
		return st, nil
	}
	if _, err := tx.ExecContext(ctx, "UPDATE buddies SET blocked_from = state, state = 'blocked' WHERE id = ?", id); err != nil {
		return st, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE request_out SET state = 'failed' WHERE buddy_id = ? AND state IN ('queued', 'sent')", id); err != nil {
		return st, err
	}
	if rotate {
		return st, markRotationDue(ctx, tx)
	}
	return st, nil
}

// BlockBuddy blocks buddy id, remembering the state it was in (Buddy's
// BlockedFrom), and fails our unanswered requests to it. With rotate, a
// presence key rotation is marked due in the same transaction. It returns
// the state before.
func (s *Store) BlockBuddy(ctx context.Context, id int64, rotate bool) (BuddyState, error) {
	var st BuddyState
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		st, err = blockTx(ctx, tx, id, rotate)
		return err
	})
	return st, err
}

// RemoveBuddy deletes buddy id with its outbox and history, as DeleteBuddy
// does. With rotate, a presence key rotation is marked due in the same
// transaction.
func (s *Store) RemoveBuddy(ctx context.Context, id int64, rotate bool) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM buddies WHERE id = ?", id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		if rotate {
			return markRotationDue(ctx, tx)
		}
		return nil
	})
}
