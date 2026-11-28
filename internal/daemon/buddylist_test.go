package daemon

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/aghman/openaim/internal/body"
	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/identity"
	"github.com/aghman/openaim/internal/invite"
	"github.com/aghman/openaim/internal/store"
	pb "github.com/aghman/openaim/internal/wirepb"
)

// TestResendRequest: asking a pending_out buddy again seals a new first
// contact (new ephemeral key and msg_id, so new bytes), abandons the old
// request and delivers the new one where the old one went.
func TestResendRequest(t *testing.T) {
	w := newWire(t)
	contact := "/dns4/relay.example.net/tcp/4001/p2p/" + testPeerID(t, 1) + "/p2p-circuit/p2p/" + testPeerID(t, 2)
	alice := w.add(nodeOpts{name: "Alice", contact: contact})
	bob := w.add(nodeOpts{name: "Bob"})
	inv, err := alice.CreateInvite(InviteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	first, err := bob.AddBuddyWith(ctx, AddBuddyOptions{Invite: inv.Link, Greeting: "hi"})
	if err != nil {
		t.Fatal(err)
	}
	ba := mustBuddy(t, bob, alice.Identity())
	old, _ := bob.store.Requests(ctx, ba.ID)

	again, err := bob.ResendRequest(ctx, alice.Identity().String(), "hi again")
	if err != nil || again.RequestErr != nil || again.Request == nil || again.Request.State != store.RequestSent {
		t.Fatalf("resend %+v %v", again, err)
	}
	if again.Request.ID == first.Request.ID || again.Request.MsgID == first.Request.MsgID || again.Request.E == first.Request.E {
		t.Fatal("the request wasn't sealed afresh")
	}
	rs, _ := bob.store.Requests(ctx, ba.ID)
	if len(rs) != 2 || rs[0].State != store.RequestFailed || rs[1].State != store.RequestSent || rs[1].ContactHint != contact {
		t.Fatalf("requests %+v %+v", rs[0], rs[1])
	}
	if bytes.Equal(rs[1].Frames[0], old[0].Frames[0]) {
		t.Fatal("same frame bytes")
	}
	ds := w.deliveries()
	last := ds[len(ds)-1]
	if last.to.Kind != TargetFirstContact || last.to.ContactHint != contact || !bytes.Equal(last.frames[0], rs[1].Frames[0]) ||
		last.errs[len(last.errs)-1] != nil {
		t.Fatalf("delivery %+v", last)
	}
	_, req := openRequest(t, alice, last.frames)
	if req.GetGreeting() != "hi again" {
		t.Fatalf("request %v", req)
	}
	// Alice got both, merged.
	if d, _ := alice.Details(ctx, mustBuddy(t, alice, bob.Identity())); d.Request.Count != 2 || d.Request.Greeting != "hi again" {
		t.Fatalf("alice's view %+v", d.Request)
	}
	// Only the new one is redelivered.
	before := len(w.deliveries())
	if n, err := bob.RedeliverRequests(ctx); err != nil || n != 1 {
		t.Fatalf("redeliver %d %v", n, err)
	}
	if ds := w.deliveries(); len(ds) != before+1 || !bytes.Equal(ds[before].frames[0], rs[1].Frames[0]) {
		t.Fatal("redelivered the wrong request")
	}

	// Only pending_out buddies.
	if _, err := alice.ResendRequest(ctx, bob.Identity().String(), ""); !errors.Is(err, ErrNotPending) {
		t.Fatalf("resend to pending_in: %v", err)
	}
	if _, err := alice.AcceptBuddy(ctx, bob.Identity().String()); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.ResendRequest(ctx, alice.Identity().String(), ""); !errors.Is(err, ErrNotPending) {
		t.Fatalf("resend to accepted: %v", err)
	}
	if _, err := bob.ResendRequest(ctx, alice.Identity().String(), string(make([]byte, 300))); !errors.Is(err, ErrInvalid) {
		t.Fatalf("long greeting: %v", err)
	}
}

// TestUnblockRestoresState: unblocking returns a buddy to the state it was
// blocked from.
func TestUnblockRestoresState(t *testing.T) {
	w := newWire(t)
	alice := w.add(nodeOpts{name: "Alice"})
	bob := w.add(nodeOpts{name: "Bob"})
	carol := w.add(nodeOpts{name: "Carol"})
	befriendWire(t, alice, bob)

	if _, err := alice.UnblockBuddy(ctx, bob.Identity().String()); !errors.Is(err, ErrNotBlocked) {
		t.Fatalf("unblock an accepted buddy: %v", err)
	}

	// Accepted: an IM queued to Bob is failed by the block and stays failed.
	alice.SetFrameSink(nil)
	m, err := alice.SendIM(ctx, bob.Identity().String(), "bye?")
	if err != nil {
		t.Fatal(err)
	}
	alice.SetFrameSink(wireSink{w: w, from: alice.Identity()})
	bl, err := alice.BlockBuddy(ctx, bob.Identity().String())
	if err != nil || bl.State != store.Blocked {
		t.Fatal(err)
	}
	if b := mustBuddy(t, alice, bob.Identity()); b.BlockedFrom != store.Accepted {
		t.Fatalf("blocked from %q", b.BlockedFrom)
	}
	k := ownPresenceKey(t, alice)
	before := len(w.deliveries())
	ub, err := alice.UnblockBuddy(ctx, bob.Identity().String())
	if err != nil || ub.State != store.Accepted || ub.BlockedFrom != "" {
		t.Fatalf("unblock %+v %v", ub, err)
	}
	if b := mustBuddy(t, alice, bob.Identity()); b.State != store.Accepted || b.BlockedFrom != "" {
		t.Fatalf("stored %+v", b)
	}
	// Bob is sent the current (rotated) key, and his frames count again.
	ds := w.deliveries()[before:]
	if ks := acceptsTo(t, alice, bob, ds); len(ks) != 1 || !bytes.Equal(ks[0], k) {
		t.Fatalf("bob got %x", ks)
	}
	if p := heldKey(t, bob, alice); !bytes.Equal(p.PresenceKey, k) {
		t.Fatal("bob doesn't hold the current key")
	}
	if _, err := alice.HandleFrame(ctx, sealFrom(t, bob, alice.Identity(), frame.IM, []byte("back"))[0]); err != nil {
		t.Fatalf("IM after unblock: %v", err)
	}
	if h, _ := alice.History(ctx, bob.Identity().String(), 10); len(h) == 0 || h[0].MsgID != m.MsgID || h[0].State != store.Failed {
		t.Fatalf("history %+v", h)
	}

	// Pending_out: back to waiting, our requests still abandoned.
	nobody := peer(t, 9).Public()
	if _, err := alice.AddBuddy(ctx, nobody.String(), "", ""); err != nil {
		t.Fatal(err)
	}
	tracked := alice.keyring.Len()
	if _, err := alice.BlockBuddy(ctx, nobody.String()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ownPresenceKey(t, alice), k) {
		t.Fatal("blocking a pending_out buddy rotated the key")
	}
	ub, err = alice.UnblockBuddy(ctx, nobody.String())
	if err != nil || ub.State != store.PendingOut {
		t.Fatalf("unblock pending_out %+v %v", ub, err)
	}
	if d, _ := alice.Details(ctx, ub); d.OutRequest == nil || d.OutRequest.State != store.RequestFailed {
		t.Fatalf("request after unblock %+v", d.OutRequest)
	}
	if alice.keyring.Len() != tracked {
		t.Fatal("pending_out buddy not tracked after unblock")
	}

	// Pending_in: the request waits again.
	if _, err := carol.AddBuddy(ctx, alice.Identity().String(), "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.BlockBuddy(ctx, carol.Identity().String()); err != nil {
		t.Fatal(err)
	}
	ub, err = alice.UnblockBuddy(ctx, carol.Identity().String())
	if err != nil || ub.State != store.PendingIn {
		t.Fatalf("unblock pending_in %+v %v", ub, err)
	}
	if alice.keyring.Len() != tracked {
		t.Fatal("pending_in buddy tracked")
	}
	if _, err := alice.AcceptBuddy(ctx, carol.Identity().String()); err != nil {
		t.Fatal(err)
	}
	if mustBuddy(t, carol, alice.Identity()).State != store.Accepted {
		t.Fatal("carol not accepted")
	}
}

// TestBuddyListQueries: BuddyList reads the whole list in a fixed number of
// queries, and agrees with the per-buddy lookups.
func TestBuddyListQueries(t *testing.T) {
	w := newWire(t)
	alice := w.add(nodeOpts{name: "Alice"})
	bob := w.add(nodeOpts{name: "Bob"})
	befriendWire(t, alice, bob)

	var seed byte = 10
	grow := func(n int) {
		t.Helper()
		for range n {
			// One we ask (with a request), one who asks us.
			if _, err := alice.AddBuddyWith(ctx, AddBuddyOptions{Invite: invite.Invite{Key: peer(t, seed).Public()}.String()}); err != nil {
				t.Fatal(err)
			}
			seed++
			from := peer(t, seed)
			seed++
			for _, f := range requestTo(t, from, alice.Identity(), "hello") {
				if _, err := alice.HandleFrame(ctx, f); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	count := func() (int64, []BuddyEntry) {
		t.Helper()
		before := alice.store.Statements()
		list, err := alice.BuddyList(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return alice.store.Statements() - before, list
	}
	grow(2)
	small, list := count()
	if len(list) != 5 {
		t.Fatalf("%d buddies", len(list))
	}
	grow(20)
	large, list := count()
	if len(list) != 45 || small != large || large > 5 {
		t.Fatalf("%d buddies: %d queries, %d for 5 buddies", len(list), large, small)
	}
	// The same as the one-at-a-time lookups.
	for _, e := range list {
		d, err := alice.Details(ctx, e.Buddy)
		if err != nil {
			t.Fatal(err)
		}
		c, err := alice.HandleCheck(ctx, e.Buddy)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(d, e.Details) || !reflect.DeepEqual(c, e.Check) {
			t.Fatalf("%s: listed %+v %+v, looked up %+v %+v", e.Buddy.Key.KeyID(), e.Details, e.Check, d, c)
		}
	}
}

// requestTo seals a BUDDY_REQUEST from id to me.
func requestTo(t *testing.T, id *identity.Identity, me identity.PublicKey, greeting string) [][]byte {
	t.Helper()
	_, b, err := body.Marshal(&pb.BuddyRequest{Greeting: greeting})
	if err != nil {
		t.Fatal(err)
	}
	in := frame.Inner{Type: frame.BuddyRequest, Time: frame.Timestamp(time.Now()), Body: b}
	s, err := frame.SealFirstContact(id, me, frame.LayoutMesh, in.Marshal(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return s.Frames
}
