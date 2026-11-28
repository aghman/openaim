package store

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/aghman/openaim/internal/frame"
)

func TestPeerPreviousPresenceKey(t *testing.T) {
	s := open(t, ":memory:")
	id := addBuddy(t, s, 1)
	a, b := bytes.Repeat([]byte{0xa}, 32), bytes.Repeat([]byte{0xb}, 32)
	if _, err := s.UpdatePeer(ctx, id, PeerUpdate{PresenceKey: a, PresenceOverlap: time.Hour}, testNow); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.Peer(ctx, id); p.PrevPresenceKey != nil || len(p.PresenceKeys(testNow)) != 1 {
		t.Fatalf("first key has a previous one: %+v", p)
	}
	if _, err := s.UpdatePeer(ctx, id, PeerUpdate{PresenceKey: b, PresenceOverlap: time.Hour}, testNow); err != nil {
		t.Fatal(err)
	}
	p, _ := s.Peer(ctx, id)
	if !bytes.Equal(p.PresenceKey, b) || !bytes.Equal(p.PrevPresenceKey, a) || !p.PrevPresenceUntil.Equal(testNow.Add(time.Hour)) {
		t.Fatalf("after a new key: %+v", p)
	}
	// The same key again keeps the previous one and its deadline.
	if _, err := s.UpdatePeer(ctx, id, PeerUpdate{PresenceKey: b, PresenceOverlap: time.Hour}, testNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.Peer(ctx, id); !bytes.Equal(p.PrevPresenceKey, a) || !p.PrevPresenceUntil.Equal(testNow.Add(time.Hour)) {
		t.Fatalf("after the same key: %+v", p)
	}
	// Any update after the overlap drops it.
	name := "x"
	if _, err := s.UpdatePeer(ctx, id, PeerUpdate{DisplayName: &name}, testNow.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.Peer(ctx, id); p.PrevPresenceKey != nil || !bytes.Equal(p.PresenceKey, b) {
		t.Fatalf("after the overlap: %+v", p)
	}
}

func TestRotatePresenceKey(t *testing.T) {
	s := open(t, ":memory:")
	acc := addBuddy(t, s, 1)
	if _, err := s.AddBuddy(ctx, Buddy{Key: key(t, 2), State: PendingIn}); err != nil {
		t.Fatal(err)
	}
	gone := addBuddy(t, s, 3)
	if err := s.SetPresenceKey(ctx, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	// A removal marks the rotation due in its own transaction.
	if err := s.RemoveBuddy(ctx, gone, true); err != nil {
		t.Fatal(err)
	}
	if due, err := s.PresenceRotationDue(ctx); err != nil || !due {
		t.Fatalf("due %v %v", due, err)
	}
	if err := s.RemoveBuddy(ctx, gone, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removing twice: %v", err)
	}
	ck := frame.NewConvKey([32]byte{7})
	seal := func(b Buddy, seq uint64) (*frame.Sealed, frame.ContentType, error) {
		in := frame.Inner{Type: frame.BuddyAccept, Time: frame.Timestamp(testNow), Seq: seq, Body: []byte("k")}
		sl, err := frame.Seal(ck, ck.Tag(frame.Day(testNow)), frame.LayoutMesh, in.Marshal())
		return sl, frame.BuddyAccept, err
	}
	old, err := s.EnqueueReplacing(ctx, acc, func(seq uint64) (*frame.Sealed, frame.ContentType, error) { return seal(Buddy{}, seq) })
	if err != nil {
		t.Fatal(err)
	}
	nk := bytes.Repeat([]byte{2}, 32)
	msgs, err := s.RotatePresenceKey(ctx, nk, seal)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || msgs[0].Buddy.ID != acc {
		t.Fatalf("rotation went to %+v", msgs)
	}
	if k, _ := s.PresenceKey(ctx); !bytes.Equal(k, nk) {
		t.Fatal("new key not stored")
	}
	if due, _ := s.PresenceRotationDue(ctx); due {
		t.Fatal("still due")
	}
	if o, _ := s.Outgoing(ctx, old.ID); o.State != Failed {
		t.Fatalf("superseded accept is %s", o.State)
	}
	if ps, _ := s.Pending(ctx, acc); len(ps) != 1 || ps[0].ID != msgs[0].Out.ID {
		t.Fatalf("pending %+v", ps)
	}
	// Blocking marks it due too, and fails our requests.
	if st, err := s.BlockBuddy(ctx, acc, true); err != nil || st != Accepted {
		t.Fatalf("block: %s %v", st, err)
	}
	if b, _ := s.Buddy(ctx, acc); b.State != Blocked {
		t.Fatalf("state %s", b.State)
	}
	if due, _ := s.PresenceRotationDue(ctx); !due {
		t.Fatal("block didn't mark the rotation due")
	}
	if err := s.ClearPresenceRotationDue(ctx); err != nil {
		t.Fatal(err)
	}
	if due, _ := s.PresenceRotationDue(ctx); due {
		t.Fatal("not cleared")
	}
}
