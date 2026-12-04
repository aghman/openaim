package daemon

import (
	"bytes"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"

	"github.com/aghman/openaim/internal/body"
	"github.com/aghman/openaim/internal/daemon/nettest"
	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/store"
	pb "github.com/aghman/openaim/internal/wirepb"
)

// befriendWire makes a and x buddies on the in-memory wire: x asks, a
// accepts.
func befriendWire(t *testing.T, a, x *Node) {
	t.Helper()
	if _, err := x.AddBuddy(ctx, a.Identity().String(), "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := a.AcceptBuddy(ctx, x.Identity().String()); err != nil {
		t.Fatal(err)
	}
	if mustBuddy(t, a, x.Identity()).State != store.Accepted || mustBuddy(t, x, a.Identity()).State != store.Accepted {
		t.Fatal("not accepted")
	}
}

func ownPresenceKey(t *testing.T, n *Node) []byte {
	t.Helper()
	k, err := n.store.PresenceKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// heldKey is the presence key n holds for buddy of.
func heldKey(t *testing.T, n, of *Node) store.Peer {
	t.Helper()
	p, err := n.Peer(ctx, mustBuddy(t, n, of.Identity()))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// acceptsTo lists the BUDDY_ACCEPT presence keys delivered to x in ds.
func acceptsTo(t *testing.T, from, x *Node, ds []delivery) [][]byte {
	t.Helper()
	p, err := from.id.Pair(x.Identity())
	if err != nil {
		t.Fatal(err)
	}
	var keys [][]byte
	for _, d := range ds {
		if d.to.Key != x.Identity() || d.from != from.Identity() || d.to.Kind != TargetBuddy {
			continue
		}
		in, err := openSealed(frame.NewConvKey(p.Send), d.frames)
		if err != nil || in.Type != frame.BuddyAccept {
			continue
		}
		m, err := body.Unmarshal(frame.BuddyAccept, in.Body)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, m.(*pb.BuddyAccept).GetPresenceKey())
	}
	return keys
}

// TestRemoveRotatesPresenceKey (design §5.4): removing or blocking an
// accepted buddy makes a new presence key, persists it, and sends it in a
// BUDDY_ACCEPT to every remaining accepted buddy, who keep the old one for
// decrypting only during the overlap. The buddy who left gets nothing.
func TestRemoveRotatesPresenceKey(t *testing.T) {
	w := newWire(t)
	alice := w.add(nodeOpts{name: "Alice"})
	bob := w.add(nodeOpts{name: "Bob"})
	carol := w.add(nodeOpts{name: "Carol"})
	dave := w.add(nodeOpts{name: "Dave"})
	for _, x := range []*Node{bob, carol, dave} {
		befriendWire(t, alice, x)
	}
	k0 := ownPresenceKey(t, alice)
	for _, x := range []*Node{bob, carol, dave} {
		if p := heldKey(t, x, alice); !bytes.Equal(p.PresenceKey, k0) || p.PrevPresenceKey != nil {
			t.Fatalf("%s holds %x", x.cfg.DisplayName, p.PresenceKey)
		}
	}
	// A request waiting for us (pending_in) holds no key: removing it
	// rotates nothing.
	erin := w.add(nodeOpts{name: "Erin"})
	if _, err := erin.AddBuddy(ctx, alice.Identity().String(), "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.RemoveBuddy(ctx, erin.Identity().String()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ownPresenceKey(t, alice), k0) {
		t.Fatal("removing a pending_in buddy rotated the key")
	}
	if n := alice.Metrics().Value("openaim_presence_key_rotations_total"); n != 0 {
		t.Fatalf("%v rotations counted", n)
	}

	// Removing Dave rotates it.
	before := len(w.deliveries())
	if _, err := alice.RemoveBuddy(ctx, dave.Identity().String()); err != nil {
		t.Fatal(err)
	}
	k1 := ownPresenceKey(t, alice)
	if bytes.Equal(k1, k0) {
		t.Fatal("presence key not rotated")
	}
	if n := alice.Metrics().Value("openaim_presence_key_rotations_total"); n != 1 {
		t.Fatalf("%v rotations counted, want 1", n)
	}
	if due, _ := alice.store.PresenceRotationDue(ctx); due {
		t.Fatal("rotation still marked due")
	}
	ds := w.deliveries()[before:]
	// One BUDDY_ACCEPT each to Bob and Carol, none to Dave, and no replies:
	// an accept from an accepted buddy isn't answered.
	if len(ds) != 2 {
		t.Fatalf("%d deliveries after removal", len(ds))
	}
	if ks := acceptsTo(t, alice, dave, ds); len(ks) != 0 {
		t.Fatal("the removed buddy got the new key")
	}
	now := time.Now()
	for _, x := range []*Node{bob, carol} {
		if ks := acceptsTo(t, alice, x, ds); len(ks) != 1 || !bytes.Equal(ks[0], k1) {
			t.Fatalf("%s got %x", x.cfg.DisplayName, ks)
		}
		p := heldKey(t, x, alice)
		if !bytes.Equal(p.PresenceKey, k1) || !bytes.Equal(p.PrevPresenceKey, k0) {
			t.Fatalf("%s holds %x, previous %x", x.cfg.DisplayName, p.PresenceKey, p.PrevPresenceKey)
		}
		if d := p.PrevPresenceUntil.Sub(now); d < PresenceKeyOverlap-time.Minute || d > PresenceKeyOverlap+time.Minute {
			t.Fatalf("overlap ends in %v", d)
		}
		if ks := p.PresenceKeys(now); len(ks) != 2 || !bytes.Equal(ks[0], k1) || !bytes.Equal(ks[1], k0) {
			t.Fatalf("keys to try now: %x", ks)
		}
		if ks := p.PresenceKeys(now.Add(PresenceKeyOverlap + time.Minute)); len(ks) != 1 || !bytes.Equal(ks[0], k1) {
			t.Fatalf("keys to try after the overlap: %x", ks)
		}
		// Their DATA frames still reach her.
		if _, err := alice.HandleFrame(ctx, sealFrom(t, x, alice.Identity(), frame.IM, []byte("still here"))[0]); err != nil {
			t.Fatal(err)
		}
	}
	if p := heldKey(t, dave, alice); !bytes.Equal(p.PresenceKey, k0) {
		t.Fatal("dave's copy changed")
	}

	// Blocking Carol rotates it again; only Bob gets the new key.
	before = len(w.deliveries())
	if _, err := alice.BlockBuddy(ctx, carol.Identity().String()); err != nil {
		t.Fatal(err)
	}
	k2 := ownPresenceKey(t, alice)
	if bytes.Equal(k2, k1) {
		t.Fatal("blocking didn't rotate")
	}
	ds = w.deliveries()[before:]
	if ks := acceptsTo(t, alice, bob, ds); len(ds) != 1 || len(ks) != 1 || !bytes.Equal(ks[0], k2) {
		t.Fatalf("after block: %d deliveries, bob got %x", len(ds), ks)
	}
	if p := heldKey(t, bob, alice); !bytes.Equal(p.PresenceKey, k2) || !bytes.Equal(p.PrevPresenceKey, k1) {
		t.Fatalf("bob holds %x, previous %x", p.PresenceKey, p.PrevPresenceKey)
	}
	if p := heldKey(t, carol, alice); !bytes.Equal(p.PresenceKey, k1) {
		t.Fatal("the blocked buddy got the new key")
	}
	// Removing the blocked Carol doesn't rotate: she was rotated out.
	if _, err := alice.RemoveBuddy(ctx, carol.Identity().String()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ownPresenceKey(t, alice), k2) {
		t.Fatal("removing a blocked buddy rotated again")
	}

	// The new key survives a restart.
	alice.Close()
	again, err := Open(ctx, alice.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if !bytes.Equal(ownPresenceKey(t, again), k2) {
		t.Fatal("restart lost the rotated key")
	}
}

// TestRotationQueuedAndSuperseding: without a transport the rotation's
// BUDDY_ACCEPTs stay queued in the outbox, one per buddy (a later accept
// supersedes an earlier queued one), and a rotation interrupted by a crash
// is finished when the daemon next opens.
func TestRotationQueuedAndSuperseding(t *testing.T) {
	w := newWire(t)
	alice := w.add(nodeOpts{name: "Alice"})
	bob := w.add(nodeOpts{name: "Bob"})
	carol := w.add(nodeOpts{name: "Carol"})
	dave := w.add(nodeOpts{name: "Dave"})
	for _, x := range []*Node{bob, carol, dave} {
		befriendWire(t, alice, x)
	}
	accepts := func(n *Node, of *Node) []*store.Outgoing {
		t.Helper()
		ms, err := n.store.Pending(ctx, mustBuddy(t, n, of.Identity()).ID)
		if err != nil {
			t.Fatal(err)
		}
		var out []*store.Outgoing
		for _, m := range ms {
			if m.ContentType == frame.BuddyAccept {
				out = append(out, m)
			}
		}
		return out
	}
	if n := len(accepts(alice, bob)); n != 1 {
		t.Fatalf("%d accepts queued to bob", n)
	}
	alice.SetFrameSink(nil)
	if _, err := alice.RemoveBuddy(ctx, dave.Identity().String()); err != nil {
		t.Fatal(err)
	}
	k1 := ownPresenceKey(t, alice)
	// The rotation's accept replaced the first one: one queued per buddy,
	// with the new key.
	p, _ := alice.id.Pair(bob.Identity())
	for _, x := range []*Node{bob, carol} {
		q := accepts(alice, x)
		if len(q) != 1 {
			t.Fatalf("%d accepts queued to %s", len(q), x.cfg.DisplayName)
		}
		if x == bob {
			in, err := openSealed(frame.NewConvKey(p.Send), q[0].Frames)
			if err != nil {
				t.Fatal(err)
			}
			m, _ := body.Unmarshal(frame.BuddyAccept, in.Body)
			if !bytes.Equal(m.(*pb.BuddyAccept).GetPresenceKey(), k1) {
				t.Fatal("queued accept has the old key")
			}
		}
	}

	// A crash between removing Carol and rotating: the mark is set in the
	// removal's transaction, and the next Open rotates.
	if err := alice.store.RemoveBuddy(ctx, mustBuddy(t, alice, carol.Identity()).ID, true); err != nil {
		t.Fatal(err)
	}
	alice.untrackBuddy(carol.Identity())
	if due, _ := alice.store.PresenceRotationDue(ctx); !due {
		t.Fatal("rotation not marked due")
	}
	alice.Close()
	again, err := Open(ctx, alice.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	k2 := ownPresenceKey(t, again)
	if bytes.Equal(k2, k1) {
		t.Fatal("interrupted rotation not finished")
	}
	if due, _ := again.store.PresenceRotationDue(ctx); due {
		t.Fatal("rotation still due after open")
	}
	if q := accepts(again, bob); len(q) != 1 {
		t.Fatalf("%d accepts queued to bob after the restart", len(q))
	}
}

// TestNetworkRotationReachesOfflineBuddy: a remaining buddy who is offline
// when we remove someone gets the new presence key from the router once
// they're back; the removed buddy, still online, never does.
func TestNetworkRotationReachesOfflineBuddy(t *testing.T) {
	r := nettest.StartRelay(t, &relay.RelayLimit{Duration: time.Minute, Data: 1 << 22})
	a, b, c := newNetDaemon(t, "alice", r), newNetDaemon(t, "bob", r), newNetDaemon(t, "carol", r)
	befriend(t, a, b)
	befriend(t, a, c)
	k0 := ownPresenceKey(t, a.Node)
	cKey := c.Identity()

	ia := a.mark()
	c.stop()
	a.waitEvent(ia, "carol offline", presenceOf(cKey, Offline))
	if _, err := a.RemoveBuddy(ctx, b.Identity().String()); err != nil {
		t.Fatal(err)
	}
	k1 := ownPresenceKey(t, a.Node)
	if bytes.Equal(k0, k1) {
		t.Fatal("not rotated")
	}
	cb := mustBuddy(t, a.Node, cKey)
	if ms, _ := a.store.Pending(ctx, cb.ID); len(ms) == 0 {
		t.Fatal("nothing queued for carol")
	}

	c.start()
	waitUntil(t, "carol has alice's new key", func() bool {
		ca, err := c.store.BuddyByKey(ctx, a.Identity())
		if err != nil {
			return false
		}
		p, err := c.store.Peer(ctx, ca.ID)
		return err == nil && bytes.Equal(p.PresenceKey, k1)
	})
	waitUntil(t, "the accept acked", func() bool {
		ms, err := a.store.Pending(ctx, cb.ID)
		return err == nil && len(ms) == 0
	})
	if p := heldKey(t, b.Node, a.Node); !bytes.Equal(p.PresenceKey, k0) {
		t.Fatal("the removed buddy got the new key")
	}
}
