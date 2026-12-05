package daemon

import (
	"context"
	"errors"
	"fmt"
	"time"

	lpeer "github.com/libp2p/go-libp2p/core/peer"

	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/identity"
	"github.com/aghman/openaim/internal/rendezvous"
	"github.com/aghman/openaim/internal/router"
	"github.com/aghman/openaim/internal/store"
)

// Rendezvous lookups (spec/dht-records.md): for each accepted buddy without
// a live session we look up their record on a schedule, backing off from
// LookupMin to LookupMax while they stay unreachable, and at once (spaced
// by lookupSpacing) when a message is queued for them. A record found goes
// to the reach table, and we announce ourselves to the peer it names.

// lookupLoop starts the lookups that are due.
func (s *netState) lookupLoop() {
	defer s.wg.Done()
	for {
		now := s.n.now()
		wake := now.Add(s.o.LookupMax)
		type job struct {
			id int64
			k  identity.PublicKey
		}
		var due []job
		s.mu.Lock()
		for id, l := range s.lookups {
			switch {
			case l.running:
			case !now.Before(l.next):
				l.running, l.last = true, now
				due = append(due, job{id, l.key})
			case l.next.Before(wake):
				wake = l.next
			}
		}
		s.mu.Unlock()
		for _, j := range due {
			if !s.goBackground(func(ctx context.Context) { s.scheduledLookup(ctx, j.id, j.k) }) {
				s.finishLookup(j.id, false)
			}
		}
		t := time.NewTimer(max(wake.Sub(now), 50*time.Millisecond))
		select {
		case <-t.C:
		case <-s.kick:
		case <-s.ctx.Done():
			t.Stop()
			return
		}
		t.Stop()
	}
}

// scheduledLookup looks the buddy up unless a live session makes it moot.
func (s *netState) scheduledLookup(ctx context.Context, id int64, k identity.PublicKey) {
	if s.liveRoute(id) {
		s.finishLookup(id, true)
		return
	}
	_, err := s.lookup(ctx, id, k)
	if err != nil && ctx.Err() == nil {
		s.log.Debug("rendezvous lookup", "buddy", k.KeyID(), "err", err)
	}
	s.finishLookup(id, false)
}

// finishLookup schedules the buddy's next lookup: after LookupMax while a
// session is live, else after the backoff, which doubles.
func (s *netState) finishLookup(id int64, live bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.lookups[id]
	if l == nil {
		return
	}
	l.running = false
	now := s.n.now()
	if live {
		l.backoff = s.o.LookupMin
		l.next = now.Add(s.o.LookupMax)
		return
	}
	l.next = now.Add(l.backoff)
	l.backoff = min(2*l.backoff, s.o.LookupMax)
}

// lookupSoon asks for a lookup of the buddy now, unless one ran in the last
// lookupSpacing.
func (s *netState) lookupSoon(id int64) {
	s.mu.Lock()
	l := s.lookups[id]
	if l != nil && !l.running && s.n.now().Sub(l.last) >= lookupSpacing {
		l.next = s.n.now()
	}
	s.mu.Unlock()
	s.wakeLookups()
}

func (s *netState) wakeLookups() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// lookup finds the buddy's rendezvous record, feeds it to the reach table
// and, unless a session with them is live already, announces us to the peer
// it names.
func (s *netState) lookup(ctx context.Context, id int64, k identity.PublicKey) (rendezvous.Found, error) {
	p, err := s.n.pair(k)
	if err != nil {
		return rendezvous.Found{}, err
	}
	if !s.liveRoute(id) {
		// We're trying to reach them, so they may well be looking for us.
		s.hurry(k)
	}
	lctx, cancel := context.WithTimeout(ctx, s.o.LookupTimeout)
	f, err := rendezvous.Lookup(lctx, countingDHT{getter: s.dht, m: s.met}, p.Recv, s.n.now())
	cancel()
	s.met.lookups.With(foundLabel(err, rendezvous.ErrNotFound)).Inc()
	if err != nil {
		return f, err
	}
	h := router.IPHint{Peer: f.ID, Addrs: f.Addrs, Seq: f.Seq, IssuedAt: f.IssuedAt, ExpiresAt: f.ExpiresAt}
	if err := s.rch.Update(id, router.FromRendezvous, h, s.n.now()); err != nil && !errors.Is(err, router.ErrStaleHint) {
		return f, fmt.Errorf("daemon: the route table refused the record: %w", err)
	}
	s.attribute(id, k, f.ID, false)
	if !s.liveRoute(id) {
		ai := f.AddrInfo()
		if err := s.announce(ctx, id, k, &ai); err != nil && ctx.Err() == nil {
			s.log.Debug("announce after lookup", "buddy", k.KeyID(), "peer", f.ID, "err", err)
		}
	}
	return f, nil
}

// LookupResult is what LookupBuddy found.
type LookupResult struct {
	Buddy store.Buddy
	// Found is set when a valid, unexpired record was found; Record is it
	// (its locator, day and seq).
	Found  bool
	Record rendezvous.Found
	// Days are the UTC days tried (days since the OpenAIM epoch).
	Days []uint32
	// Err says why nothing usable was found (Found false), or, with Found,
	// why the record could not be used. DayErrs has the reason per day
	// when no day had a record.
	Err     error
	DayErrs []DayError
	Took    time.Duration
}

// DayError is why a lookup found nothing under one day's key.
type DayError struct {
	Day uint32
	Err error
}

// AddrInfo is the peer the record names.
func (r LookupResult) AddrInfo() lpeer.AddrInfo { return r.Record.AddrInfo() }

// LookupBuddy looks a buddy up in the DHT now (`openaim lookup`) and
// reports what it found, or why it found nothing. A record found also feeds
// the router, and we announce ourselves there unless a session with them is
// live. Errors are for the call itself: no network, no such buddy, or a
// blocked one.
func (n *Node) LookupBuddy(ctx context.Context, sel string) (LookupResult, error) {
	s := n.net
	if s == nil {
		return LookupResult{}, ErrOffline
	}
	if !s.ip() {
		return LookupResult{}, ErrNoIP
	}
	b, err := n.FindBuddy(ctx, sel)
	if err != nil {
		return LookupResult{}, err
	}
	if b.State == store.Blocked {
		return LookupResult{}, fmt.Errorf("%w: %s", ErrBlocked, b.Key.KeyID())
	}
	start := time.Now()
	res := LookupResult{Buddy: b, Days: rendezvous.LookupDays(n.now())}
	f, err := s.lookup(ctx, b.ID, b.Key)
	res.Took = time.Since(start)
	res.Record, res.Found, res.Err = f, f.ID != "", err
	var le *rendezvous.LookupError
	if errors.As(err, &le) {
		res.Days = le.Days
		for i, d := range le.Days {
			res.DayErrs = append(res.DayErrs, DayError{Day: d, Err: le.Errs[i]})
		}
	}
	return res, nil
}

// seqStore is the publisher's rendezvous.SeqStore, in the node's store.
// Saves outlive a stopping daemon's context: the publisher's last puts
// still record their seqs.
type seqStore struct{ st *store.Store }

func (s seqStore) LastSeq(key string) (uint64, error) {
	return s.st.RendezvousSeq(context.Background(), key)
}

func (s seqStore) SaveSeq(key string, day uint32, seq uint64) error {
	return s.st.SaveRendezvousSeq(context.Background(), key, day, seq)
}

// pruneSeqs forgets saved rendezvous seqs whose day is over by
// store.RendezvousSeqDays.
func (s *netState) pruneSeqs() {
	if _, err := s.n.store.PruneRendezvousSeqs(s.ctx, frame.Day(s.n.now())); err != nil && s.ctx.Err() == nil {
		s.log.Warn("pruning rendezvous seqs", "err", err)
	}
}
