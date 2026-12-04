package store

import (
	"bytes"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A BUDDY_ACCEPT's presence and beacon keys are stored as a pair; a new
// presence key moves the old pair to "previous" for the overlap, and the
// previous pair is offered for beacons until then and dropped after.
func TestPeerBeaconKeyPairs(t *testing.T) {
	s := open(t, ":memory:")
	id := addBuddy(t, s, 1)
	p1, b1 := bytes.Repeat([]byte{0xa}, 32), bytes.Repeat([]byte{0x1a}, 32)
	p2, b2 := bytes.Repeat([]byte{0xb}, 32), bytes.Repeat([]byte{0x1b}, 32)
	up := func(pk, bk []byte, at time.Time) {
		t.Helper()
		if _, err := s.UpdatePeer(ctx, id, PeerUpdate{PresenceKey: pk, BeaconKey: bk, PresenceOverlap: time.Hour}, at); err != nil {
			t.Fatal(err)
		}
	}
	peers := func(at time.Time) []BeaconPeer {
		t.Helper()
		ps, _, err := s.BeaconPeers(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return ps
	}

	// A presence key without a beacon key opens nothing.
	up(p1, nil, testNow)
	if ps := peers(testNow); len(ps) != 0 {
		t.Fatalf("peers without a beacon key: %+v", ps)
	}
	// The same presence key again, now with its beacon key: no previous
	// pair, the beacon key is taken.
	up(p1, b1, testNow)
	p, _ := s.Peer(ctx, id)
	if !bytes.Equal(p.BeaconKey, b1) || p.PrevPresenceKey != nil || p.PrevBeaconKey != nil {
		t.Fatalf("after adding the beacon key: %+v", p)
	}
	ps := peers(testNow)
	if len(ps) != 1 || ps[0].BuddyID != id || len(ps[0].Keys) != 1 || !bytes.Equal(ps[0].Keys[0].Presence, p1) ||
		!bytes.Equal(ps[0].Keys[0].Verify[:], b1) {
		t.Fatalf("peers: %+v", ps)
	}

	// Rotation: the old pair becomes the previous one.
	up(p2, b2, testNow)
	p, _ = s.Peer(ctx, id)
	if !bytes.Equal(p.PresenceKey, p2) || !bytes.Equal(p.BeaconKey, b2) || !bytes.Equal(p.PrevPresenceKey, p1) ||
		!bytes.Equal(p.PrevBeaconKey, b1) {
		t.Fatalf("after rotation: %+v", p)
	}
	ps, until, err := s.BeaconPeers(ctx, testNow.Add(59*time.Minute))
	if err != nil || len(ps) != 1 || len(ps[0].Keys) != 2 || !bytes.Equal(ps[0].Keys[0].Presence, p2) ||
		!bytes.Equal(ps[0].Keys[1].Presence, p1) || !bytes.Equal(ps[0].Keys[1].Verify[:], b1) ||
		!until.Equal(testNow.Add(time.Hour)) {
		t.Fatalf("during the overlap: %+v until %v, %v", ps, until, err)
	}
	ps, until, _ = s.BeaconPeers(ctx, testNow.Add(time.Hour))
	if len(ps) != 1 || len(ps[0].Keys) != 1 || !bytes.Equal(ps[0].Keys[0].Presence, p2) || !until.IsZero() {
		t.Fatalf("after the overlap: %+v until %v", ps, until)
	}
	// Any later update drops the previous pair from the row.
	name := "x"
	if _, err := s.UpdatePeer(ctx, id, PeerUpdate{DisplayName: &name}, testNow.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.Peer(ctx, id); p.PrevPresenceKey != nil || p.PrevBeaconKey != nil || !bytes.Equal(p.BeaconKey, b2) {
		t.Fatalf("after the overlap: %+v", p)
	}
	// A rotation to a key without a beacon key keeps the old pair as the
	// previous one, but offers nothing for the new key.
	up(p1, nil, testNow.Add(3*time.Hour))
	ps = peers(testNow.Add(3 * time.Hour))
	if len(ps) != 1 || len(ps[0].Keys) != 1 || !bytes.Equal(ps[0].Keys[0].Presence, p2) {
		t.Fatalf("after a rotation without a beacon key: %+v", ps)
	}
	if _, err := s.UpdatePeer(ctx, id, PeerUpdate{PresenceKey: p2, BeaconKey: []byte{1}}, testNow); err == nil {
		t.Fatal("short beacon key stored")
	}

	// Only accepted buddies count.
	for _, st := range []BuddyState{Blocked, PendingOut} {
		if err := s.SetBuddyState(ctx, id, st); err != nil {
			t.Fatal(err)
		}
		if ps := peers(testNow.Add(3 * time.Hour)); len(ps) != 0 {
			t.Fatalf("%s buddy offered: %+v", st, ps)
		}
	}
}

// The newest beacon timestamp per buddy only moves forward, survives a
// restart, and goes with the buddy.
func TestBeaconNewest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	s := open(t, path)
	a, b := addBuddy(t, s, 1), addBuddy(t, s, 2)
	n := s.BeaconNewest()
	var errs atomic.Int64
	n.OnError = func(error) { errs.Add(1) }
	for _, c := range []struct {
		id   any
		ts   uint32
		want bool
	}{
		{a, 100, true}, {a, 100, false}, {a, 99, false}, {a, 101, true},
		{b, 50, true}, {a, 101, false},
		{"not an id", 1, false},
	} {
		if got := n.Advance(c.id, c.ts); got != c.want {
			t.Fatalf("Advance(%v, %d) = %v", c.id, c.ts, got)
		}
	}
	if n.Advance(int64(999), 1) || errs.Load() != 1 {
		t.Fatalf("a missing buddy: %d errors", errs.Load())
	}
	if ts, err := s.NewestBeacon(ctx, a); err != nil || ts != 101 {
		t.Fatalf("newest %d %v", ts, err)
	}

	// Concurrent Advances of one timestamp: exactly one wins.
	var wins atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if n.Advance(b, 60) {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent wins", wins.Load())
	}

	s.Close()
	s = open(t, path)
	if s.BeaconNewest().Advance(a, 101) {
		t.Fatal("restart forgot the newest beacon")
	}
	if !s.BeaconNewest().Advance(a, 102) {
		t.Fatal("newer beacon refused after restart")
	}
	if err := s.RemoveBuddy(ctx, b, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NewestBeacon(ctx, b); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removed buddy's newest: %v", err)
	}
}
