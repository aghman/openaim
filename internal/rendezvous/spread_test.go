package rendezvous

import (
	"context"
	mrand "math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/aghman/openaim/internal/identity"
)

// putLog records the fake time of every successful put.
type putLog struct {
	clk *fakeClock
	mu  sync.Mutex
	at  map[identity.PublicKey][]time.Time
	n   int
}

func (l *putLog) add(e PublishEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e.Err == nil {
		l.at[e.Buddy] = append(l.at[e.Buddy], l.clk.Now())
		l.n++
	}
}

func (l *putLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.n
}

// runUntil fires the publisher's timers one by one, earliest first, until
// the log holds n puts; it fails if that takes the clock past limit.
func (l *putLog) runUntil(t *testing.T, n int, limit time.Time) {
	t.Helper()
	l.runUntilCond(t, func() bool { return l.count() >= n }, limit)
}

func (l *putLog) runUntilCond(t *testing.T, done func() bool, limit time.Time) {
	t.Helper()
	for !done() {
		waitFor(t, func() bool { _, ok := l.clk.nextTimer(); return ok })
		time.Sleep(2 * time.Millisecond) // let a put in progress finish
		if done() {
			return
		}
		at, _ := l.clk.nextTimer()
		if at.After(limit) {
			t.Fatalf("%d puts by %v: not done", l.count(), limit)
		}
		l.clk.Set(at)
	}
}

// spreadOK checks that the n-th put of every buddy but skip happened within
// spread of start, and not as a burst.
func (l *putLog) spreadOK(t *testing.T, start time.Time, spread time.Duration, n int, skip identity.PublicKey) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var first, last time.Time
	atStart, buddies := 0, 0
	for b, ts := range l.at {
		if b == skip {
			continue
		}
		buddies++
		at := ts[n-1]
		if at.Before(start) || at.After(start.Add(spread+time.Second)) {
			t.Errorf("put at %+v, outside the window", at.Sub(start))
		}
		if at.Before(start.Add(time.Second)) {
			atStart++
		}
		if first.IsZero() || at.Before(first) {
			first = at
		}
		last = maxTime(last, at)
	}
	if atStart > 3 || last.Sub(first) < spread/2 {
		t.Errorf("%d of %d puts in the first second, spanning %v: not spread", atStart, buddies, last.Sub(first))
	}
}

// TestPublisherSpread: after a start or a rotation, puts are spread over
// the Spread window instead of going out in one burst, and Hurry skips the
// wait for one buddy.
func TestPublisherSpread(t *testing.T) {
	const buddies, spread = 20, 3 * time.Minute
	clk := newFakeClock(testNow)
	d := newMemDHT()
	var me self // no peer ID until every pair is in
	log := &putLog{clk: clk, at: map[identity.PublicKey][]time.Time{}}
	p := newTestPublisher(t, PublisherOptions{Store: d, Self: me.get, Clock: clk, Spread: spread,
		Rand: mrand.NewChaCha8([32]byte{1}), OnPublish: log.add})
	var pairs []*identity.Pair
	for i := range buddies {
		ab, _ := newPair(t, 0xA1, byte(0x10+i))
		pairs = append(pairs, ab)
		p.SetPair(ab)
	}

	// Start: our peer ID becomes known.
	start := clk.Now()
	me.set(testPeer(t, 1), nil)
	p.Republish()
	log.runUntil(t, buddies, start.Add(spread+time.Second))
	log.spreadOK(t, start, spread, 1, identity.PublicKey{})

	// A rotation: every record is due again, and spread again. Hurry gets
	// one buddy's out at once.
	rot := clk.Now()
	hurried := pairs[7].Them
	me.set(testPeer(t, 2), nil)
	p.Hurry(hurried)
	log.runUntilCond(t, func() bool { log.mu.Lock(); defer log.mu.Unlock(); return len(log.at[hurried]) == 2 }, rot.Add(time.Second))
	log.mu.Lock()
	at, others := log.at[hurried][1], log.n-buddies-1
	log.mu.Unlock()
	if at.Sub(rot) > time.Second || others > 3 {
		t.Errorf("hurried put at +%v, with %d others", at.Sub(rot), others)
	}
	log.runUntil(t, 2*buddies, rot.Add(spread+time.Second))
	log.spreadOK(t, rot, spread, 2, hurried)
	for _, ab := range pairs {
		if f, err := Lookup(context.Background(), d, ab.Send, clk.Now()); err != nil || f.ID != testPeer(t, 2) {
			t.Errorf("lookup after the rotation: %+v, %v", f, err)
		}
	}
}

// memSeqs is a SeqStore in memory.
type memSeqs struct {
	mu sync.Mutex
	m  map[string]uint64
}

func (s *memSeqs) LastSeq(key string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[key], nil
}

func (s *memSeqs) SaveSeq(key string, _ uint32, seq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = seq
	return nil
}

// TestPublisherSeqAcrossRestart: with a SeqStore, a publisher restarted
// with its clock stepped back still signs a higher seq than before, so its
// new record wins; without one the storer refuses the new record.
func TestPublisherSeqAcrossRestart(t *testing.T) {
	ab, ba := newPair(t, 0xA1, 0xB0)
	for _, tc := range []struct {
		name string
		seqs SeqStore
	}{{"with store", &memSeqs{m: map[string]uint64{}}}, {"without", nil}} {
		t.Run(tc.name, func(t *testing.T) {
			d := newMemDHT()
			run := func(at time.Time, id peer.ID) PublishEvent {
				var ev events
				o := PublisherOptions{Store: d, Self: func() peer.AddrInfo { return peer.AddrInfo{ID: id} },
					Clock: newFakeClock(at), PutInterval: -1, Retry: time.Hour, MaxRetry: time.Hour, OnPublish: ev.add}
				if tc.seqs != nil {
					o.Seqs = tc.seqs
				}
				p, err := NewPublisher(o)
				if err != nil {
					t.Fatal(err)
				}
				p.SetPair(ab)
				e := ev.wait(t, 0, 1)[0]
				p.Close()
				return e
			}
			first := run(testNow, testPeer(t, 1))
			second := run(testNow.Add(-time.Minute), testPeer(t, 2)) // clock stepped back
			f, err := Lookup(context.Background(), d, ba.Recv, testNow)
			if tc.seqs != nil {
				if first.Err != nil || second.Err != nil || second.SeqErr != nil || second.Seq <= first.Seq {
					t.Errorf("seqs %d then %d (%v, %v, %v)", first.Seq, second.Seq, first.Err, second.Err, second.SeqErr)
				}
				if err != nil || f.ID != testPeer(t, 2) {
					t.Errorf("lookup found %v (%v), want the new record", f.ID, err)
				}
				return
			}
			if second.Seq >= first.Seq || second.Err == nil || err != nil || f.ID != testPeer(t, 1) {
				t.Errorf("without a store: seqs %d then %d (%v), lookup %v", first.Seq, second.Seq, second.Err, f.ID)
			}
		})
	}
}
