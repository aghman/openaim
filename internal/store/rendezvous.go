package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
)

// Rendezvous record seqs (rendezvous.SeqStore, spec/dht-records.md): the
// last seq signed per DHT key, so that after a restart with the clock
// stepped back the publisher still signs above its earlier records. Keys
// live for one UTC day; PruneRendezvousSeqs forgets them two days after.

// RendezvousSeqDays is how many days after its day an entry is kept.
const RendezvousSeqDays = 2

// RendezvousSeq returns the last seq saved for the DHT key, or 0 if none.
func (s *Store) RendezvousSeq(ctx context.Context, key string) (uint64, error) {
	var seq int64
	err := s.db.QueryRowContext(ctx, "SELECT seq FROM rendezvous_seqs WHERE dht_key = ?", key).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return uint64(seq), err
}

// SaveRendezvousSeq records seq as the last used for the DHT key, which is
// for day. A seq below the one saved is ignored: seqs only go up.
func (s *Store) SaveRendezvousSeq(ctx context.Context, key string, day uint32, seq uint64) error {
	if seq > math.MaxInt64 {
		return fmt.Errorf("store: rendezvous seq %d out of range", seq)
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO rendezvous_seqs (dht_key, day, seq) VALUES (?, ?, ?)
		 ON CONFLICT (dht_key) DO UPDATE SET seq = max(seq, excluded.seq), day = excluded.day`,
		key, int64(day), int64(seq))
	return err
}

// PruneRendezvousSeqs deletes the entries whose day is RendezvousSeqDays or
// more before today, and returns how many it deleted.
func (s *Store) PruneRendezvousSeqs(ctx context.Context, today uint32) (int64, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM rendezvous_seqs WHERE day + ? <= ?", RendezvousSeqDays, int64(today))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
