package store

import "context"

// Bulk reads for the buddy list: one query per table, whatever the number
// of buddies, where the per-buddy lookups (Request, Peer, Requests) would
// make several each.

// Peers returns what every buddy told us about themselves, by buddy ID.
func (s *Store) Peers(ctx context.Context) (map[int64]Peer, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+peerCols+" FROM buddy_peer")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]Peer{}
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, err
		}
		out[p.BuddyID] = p
	}
	return out, rows.Err()
}

// LatestRequests returns the latest request we sent each buddy, without
// frames, by buddy ID. Buddies we never sent one have no entry.
func (s *Store) LatestRequests(ctx context.Context) (map[int64]*OutRequest, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+reqCols+" FROM request_out WHERE id IN (SELECT max(id) FROM request_out GROUP BY buddy_id)")
	if err != nil {
		return nil, err
	}
	rs, err := scanRequests(rows)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]*OutRequest, len(rs))
	for _, r := range rs {
		out[r.BuddyID] = r
	}
	return out, nil
}

// LatestRequest returns the latest request we sent buddy id, without
// frames, or ErrNotFound.
func (s *Store) LatestRequest(ctx context.Context, id int64) (*OutRequest, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+reqCols+" FROM request_out WHERE buddy_id = ? ORDER BY id DESC LIMIT 1", id)
	if err != nil {
		return nil, err
	}
	rs, err := scanRequests(rows)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, ErrNotFound
	}
	return rs[0], nil
}
