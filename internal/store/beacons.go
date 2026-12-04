package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/aghman/openaim/internal/frame"
)

// Mesh presence beacons (migration 0009, spec/wire.md §12): the key pairs
// we verify each buddy's beacons with, and the newest beacon timestamp
// accepted from each.

// BeaconPeer is an accepted buddy whose beacons we can open: their
// (presence key, beacon key) pairs, current first (Peer.BeaconKeys).
type BeaconPeer struct {
	BuddyID int64
	Keys    []frame.BeaconKeys
}

// BeaconPeers returns every accepted buddy with at least one usable key
// pair at now, ordered by buddy ID. Pending and blocked buddies are left
// out: none of their beacons is accepted. until is when the answer next
// changes by itself (the earliest previous pair's overlap ending), zero if
// it doesn't.
func (s *Store) BeaconPeers(ctx context.Context, now time.Time) (peers []BeaconPeer, until time.Time, err error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT p."+strings.ReplaceAll(peerCols, ", ", ", p.")+" FROM buddy_peer p JOIN buddies b ON b.id = p.buddy_id"+
			" WHERE b.state = ? AND p.presence_key IS NOT NULL ORDER BY p.buddy_id",
		string(Accepted))
	if err != nil {
		return nil, time.Time{}, err
	}
	defer rows.Close()
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, time.Time{}, err
		}
		ks := p.BeaconKeys(now)
		if len(ks) == 0 {
			continue
		}
		if p.PrevPresenceKey != nil && p.PrevBeaconKey != nil && now.Before(p.PrevPresenceUntil) &&
			(until.IsZero() || p.PrevPresenceUntil.Before(until)) {
			until = p.PrevPresenceUntil
		}
		peers = append(peers, BeaconPeer{BuddyID: p.BuddyID, Keys: ks})
	}
	return peers, until, rows.Err()
}

// BeaconNewest is the store's frame.BeaconNewest: the newest beacon
// timestamp accepted per buddy, persisted, so a restart doesn't reopen the
// window for replays. IDs are buddy IDs (int64).
type BeaconNewest struct {
	s *Store
	// OnError, if set, sees database errors; Advance then reports false,
	// so the beacon is dropped.
	OnError func(error)
}

var _ frame.BeaconNewest = (*BeaconNewest)(nil)

// BeaconNewest returns the store's frame.BeaconNewest.
func (s *Store) BeaconNewest() *BeaconNewest { return &BeaconNewest{s: s} }

// Advance records ts for buddy id if it is newer than the one held, or none
// is held, and reports whether it did. A single conditional upsert makes
// the check and the update one atomic step (spec/wire.md §12.6 step 6).
// An id that isn't an int64, or names no buddy, reports false.
func (n *BeaconNewest) Advance(id any, ts uint32) bool {
	bid, ok := id.(int64)
	if !ok {
		return false
	}
	res, err := n.s.db.Exec(
		`INSERT INTO beacon_newest (buddy_id, ts) VALUES (?, ?)
		 ON CONFLICT (buddy_id) DO UPDATE SET ts = excluded.ts WHERE excluded.ts > beacon_newest.ts`,
		bid, int64(ts))
	if err == nil {
		var c int64
		if c, err = res.RowsAffected(); err == nil {
			return c == 1
		}
	}
	if n.OnError != nil {
		n.OnError(err)
	}
	return false
}

// NewestBeacon returns the newest beacon timestamp accepted from buddy id,
// or ErrNotFound if none was.
func (s *Store) NewestBeacon(ctx context.Context, id int64) (uint32, error) {
	var ts int64
	if err := s.db.QueryRowContext(ctx, "SELECT ts FROM beacon_newest WHERE buddy_id = ?", id).Scan(&ts); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	return uint32(ts), nil
}
