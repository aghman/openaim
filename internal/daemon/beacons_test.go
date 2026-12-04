package daemon

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/aghman/openaim/internal/body"
	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/identity"
	"github.com/aghman/openaim/internal/presence"
	"github.com/aghman/openaim/internal/store"
	pb "github.com/aghman/openaim/internal/wirepb"
)

// ---- a fake clock for the beacon scheduler and the presence tracker

type fakeBeaconClock struct {
	mu     sync.Mutex
	now    time.Time
	funcs  []*fakeFunc
	timers []*fakeChanTimer
}

type fakeFunc struct {
	c       *fakeBeaconClock
	at      time.Time
	f       func()
	stopped bool
}

type fakeChanTimer struct {
	c       *fakeBeaconClock
	at      time.Time
	ch      chan time.Time
	stopped bool
}

func newFakeBeaconClock() *fakeBeaconClock {
	return &fakeBeaconClock{now: time.Now().Truncate(time.Second)}
}

func (c *fakeBeaconClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// AfterFunc never runs f at once: only Advance runs due functions, in the
// caller's goroutine, so tests see every send before Advance returns.
func (c *fakeBeaconClock) AfterFunc(d time.Duration, f func()) beaconTimer {
	c.mu.Lock()
	defer c.mu.Unlock()
	ff := &fakeFunc{c: c, at: c.now.Add(d), f: f}
	c.funcs = append(c.funcs, ff)
	return ff
}

func (f *fakeFunc) Stop() bool {
	f.c.mu.Lock()
	defer f.c.mu.Unlock()
	i := slices.Index(f.c.funcs, f)
	if i < 0 {
		return false
	}
	f.c.funcs = slices.Delete(f.c.funcs, i, i+1)
	return true
}

// NewTimer is presence.Clock's.
func (c *fakeBeaconClock) NewTimer(d time.Duration) presence.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeChanTimer{c: c, at: c.now.Add(d), ch: make(chan time.Time, 1)}
	if d <= 0 {
		t.ch <- c.now
	} else {
		c.timers = append(c.timers, t)
	}
	return t
}

func (t *fakeChanTimer) C() <-chan time.Time { return t.ch }

func (t *fakeChanTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	i := slices.Index(t.c.timers, t)
	if i < 0 {
		return false
	}
	t.c.timers = slices.Delete(t.c.timers, i, i+1)
	return true
}

// Advance moves the clock by d, running each function as its time comes.
func (c *fakeBeaconClock) Advance(d time.Duration) {
	c.mu.Lock()
	end := c.now.Add(d)
	for {
		var next *fakeFunc
		for _, f := range c.funcs {
			if !f.at.After(end) && (next == nil || f.at.Before(next.at)) {
				next = f
			}
		}
		if next == nil {
			break
		}
		c.funcs = slices.DeleteFunc(c.funcs, func(x *fakeFunc) bool { return x == next })
		if next.at.After(c.now) {
			c.now = next.at
		}
		c.mu.Unlock()
		next.f()
		c.mu.Lock()
	}
	c.now = end
	c.timers = slices.DeleteFunc(c.timers, func(t *fakeChanTimer) bool {
		if t.at.After(c.now) {
			return false
		}
		t.ch <- c.now
		return true
	})
	c.mu.Unlock()
}

// ---- helpers

type sentBeacon struct {
	at    time.Time
	frame []byte
}

type beaconRecorder struct {
	clk  *fakeBeaconClock
	mu   sync.Mutex
	sent []sentBeacon
}

func (r *beaconRecorder) SendBeacon(_ context.Context, f []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, sentBeacon{at: r.clk.Now(), frame: append([]byte(nil), f...)})
	return nil
}

// take returns the beacons sent since the last call.
func (r *beaconRecorder) take() []sentBeacon {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.sent
	r.sent = nil
	return out
}

// useFakeBeaconClock makes n's beacons run on clk, with jitter from *r.
func useFakeBeaconClock(n *Node, clk *fakeBeaconClock, r *float64) {
	n.bcn.mu.Lock()
	n.bcn.clock = clk
	n.bcn.rand = func() float64 { return *r }
	n.bcn.mu.Unlock()
}

// openOwnBeacon opens a beacon of from's, sealed under presence key k,
// as a buddy would at now.
func openOwnBeacon(t *testing.T, from *Node, k []byte, f []byte, now time.Time) (frame.Inner, *pb.Presence) {
	t.Helper()
	vk, err := frame.BeaconKey(from.id, k)
	if err != nil {
		t.Fatal(err)
	}
	tbl, err := frame.NewBeaconTable(now, []frame.BeaconBuddy{{ID: 1, Keys: []frame.BeaconKeys{{Presence: k, Verify: vk}}}})
	if err != nil {
		t.Fatal(err)
	}
	r := frame.BeaconReceiver{Keys: tbl, Newest: &frame.MemBeaconNewest{}, Now: func() time.Time { return now }}
	got, err := r.Accept(f)
	if err != nil {
		t.Fatal(err)
	}
	m, err := body.Unmarshal(frame.Presence, got[0].Inner.Body)
	if err != nil {
		t.Fatal(err)
	}
	return got[0].Inner, m.(*pb.Presence)
}

// acceptsFrom decodes the BUDDY_ACCEPTs from sent to x in ds.
func acceptsFrom(t *testing.T, from, x *Node, ds []delivery) []*pb.BuddyAccept {
	t.Helper()
	p, err := from.id.Pair(x.Identity())
	if err != nil {
		t.Fatal(err)
	}
	var out []*pb.BuddyAccept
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
		out = append(out, m.(*pb.BuddyAccept))
	}
	return out
}

// wantBeaconKey checks that acc carries from's beacon key for its presence
// key, and that x holds the pair.
func wantBeaconKey(t *testing.T, from, x *Node, acc *pb.BuddyAccept) {
	t.Helper()
	vk, err := frame.BeaconKey(from.id, acc.GetPresenceKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(acc.GetBeaconKey(), vk[:]) {
		t.Fatalf("%s's accept carries beacon key %x, want %x", from.cfg.DisplayName, acc.GetBeaconKey(), vk[:])
	}
	if p := heldKey(t, x, from); !bytes.Equal(p.PresenceKey, acc.GetPresenceKey()) || !bytes.Equal(p.BeaconKey, vk[:]) {
		t.Fatalf("%s holds %x / %x", x.cfg.DisplayName, p.PresenceKey, p.BeaconKey)
	}
}

// TestBuddyAcceptCarriesBeaconKey: every BUDDY_ACCEPT carries the beacon
// key for the presence key it carries (spec/wire.md §12.4): on accepting,
// in the requester's reply, and after a rotation, where the receiver keeps
// the previous pair.
func TestBuddyAcceptCarriesBeaconKey(t *testing.T) {
	w := newWire(t)
	alice := w.add(nodeOpts{name: "Alice"})
	bob := w.add(nodeOpts{name: "Bob"})
	carol := w.add(nodeOpts{name: "Carol"})
	befriendWire(t, alice, bob)
	befriendWire(t, alice, carol)
	ds := w.deliveries()
	// Alice accepted Bob: her accept, then his reply.
	accs := acceptsFrom(t, alice, bob, ds)
	if len(accs) != 1 {
		t.Fatalf("%d accepts to bob", len(accs))
	}
	wantBeaconKey(t, alice, bob, accs[0])
	replies := acceptsFrom(t, bob, alice, ds)
	if len(replies) != 1 {
		t.Fatalf("%d replies to alice", len(replies))
	}
	wantBeaconKey(t, bob, alice, replies[0])

	// Removing Carol rotates Alice's key: Bob gets the new pair and keeps
	// the old one as the previous pair.
	k0, old := ownPresenceKey(t, alice), heldKey(t, bob, alice)
	before := len(w.deliveries())
	if _, err := alice.RemoveBuddy(ctx, carol.Identity().String()); err != nil {
		t.Fatal(err)
	}
	accs = acceptsFrom(t, alice, bob, w.deliveries()[before:])
	if len(accs) != 1 || bytes.Equal(accs[0].GetPresenceKey(), k0) {
		t.Fatalf("rotation accepts: %d", len(accs))
	}
	wantBeaconKey(t, alice, bob, accs[0])
	p := heldKey(t, bob, alice)
	if !bytes.Equal(p.PrevPresenceKey, k0) || !bytes.Equal(p.PrevBeaconKey, old.BeaconKey) {
		t.Fatalf("previous pair %x / %x", p.PrevPresenceKey, p.PrevBeaconKey)
	}
	now := time.Now()
	if ks := p.BeaconKeys(now); len(ks) != 2 || !bytes.Equal(ks[1].Presence, k0) || !bytes.Equal(ks[1].Verify[:], old.BeaconKey) {
		t.Fatalf("pairs during the overlap: %+v", ks)
	}
	if ks := p.BeaconKeys(now.Add(PresenceKeyOverlap + time.Minute)); len(ks) != 1 {
		t.Fatalf("pairs after the overlap: %+v", ks)
	}
}

// TestBeaconReceive: a beacon Alice's daemon seals is accepted by Bob's,
// marks her present through the tracker (cancelling a door-close grace),
// and gives her node number to the mesh hint hook. A replay is rejected,
// also after Bob restarts; a beacon under her previous key is accepted
// during the overlap only; and once Bob blocks her, her beacons are
// ignored.
func TestBeaconReceive(t *testing.T) {
	w := newWire(t)
	alice := w.add(nodeOpts{name: "Alice"})
	bob := w.add(nodeOpts{name: "Bob"})
	carol := w.add(nodeOpts{name: "Carol"})
	befriendWire(t, alice, bob)
	befriendWire(t, alice, carol)
	aliceAtBob := mustBuddy(t, bob, alice.Identity())

	clk := newFakeBeaconClock()
	r := 0.5
	useFakeBeaconClock(alice, clk, &r)
	rec := &beaconRecorder{clk: clk}
	alice.setBeaconMeshNode(func() uint32 { return 0x0a0b0c0d })

	tr, err := presence.New(presence.Config{Clock: clk,
		Sender: presence.SenderFunc(func(context.Context, presence.Recipient, *pb.Presence) error { return nil })})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	bob.setBeaconTracker(tr)
	type hint struct {
		id   int64
		node uint32
		at   time.Time
	}
	var hints []hint
	var hmu sync.Mutex
	bob.setBeaconMeshHint(func(id int64, node uint32, at time.Time) {
		hmu.Lock()
		hints = append(hints, hint{id, node, at})
		hmu.Unlock()
	})

	// Alice is online over IP at Bob's, then her session goes down: the
	// door-close grace runs.
	if err := tr.SetBuddies([]identity.PublicKey{alice.Identity()}); err != nil {
		t.Fatal(err)
	}
	if err := tr.SessionUp(alice.Identity(), "p"); err != nil {
		t.Fatal(err)
	}
	ipStamp := presence.Stamp{Time: frame.Timestamp(clk.Now()) - 60, Seq: 1}
	if err := tr.Received(alice.Identity(), ipStamp, &pb.Presence{State: pb.PresenceState_PRESENCE_STATE_ONLINE}); err != nil {
		t.Fatal(err)
	}
	if err := tr.SessionDown(alice.Identity(), "p"); err != nil {
		t.Fatal(err)
	}
	if st, _ := tr.Buddy(alice.Identity()); !st.InGrace || st.State != presence.Online {
		t.Fatalf("before the beacon: %+v", st)
	}

	alice.setBeaconSink(rec)
	clk.Advance(0)
	sent := rec.take()
	if len(sent) != 1 || len(sent[0].frame) != frame.BeaconLen {
		t.Fatalf("%d beacons on startup", len(sent))
	}
	f0 := sent[0].frame
	now := clk.Now()
	if err := bob.handleBeaconFrame(f0, now); err != nil {
		t.Fatal(err)
	}
	st, _ := tr.Buddy(alice.Identity())
	if st.InGrace || st.State != presence.Online || !st.LiveHeard.Equal(now) || st.MeshNode != 0x0a0b0c0d {
		t.Fatalf("after the beacon: %+v", st)
	}
	hmu.Lock()
	if len(hints) != 1 || hints[0] != (hint{aliceAtBob.ID, 0x0a0b0c0d, now}) {
		t.Fatalf("hints %+v", hints)
	}
	hmu.Unlock()
	if ts, err := bob.store.NewestBeacon(ctx, aliceAtBob.ID); err != nil || ts != frame.Timestamp(now) {
		t.Fatalf("newest %d %v", ts, err)
	}
	clk.Advance(20 * time.Minute)

	// A replay is rejected, and counted.
	if err := bob.handleBeaconFrame(f0, clk.Now()); !errors.Is(err, frame.ErrBeaconNotNewer) {
		t.Fatalf("replay: %v", err)
	}
	m := bob.Metrics()
	if m.Value("openaim_beacons_received_total", "result", "accepted") != 1 ||
		m.Value("openaim_beacons_received_total", "result", "replay") != 1 {
		t.Fatalf("metrics: %+v", m.Family("openaim_beacons_received_total"))
	}
	// Strangers' frames: unknown tag.
	junk := append([]byte(nil), f0...)
	junk[1] ^= 1
	if err := bob.handleBeaconFrame(junk, clk.Now()); !errors.Is(err, frame.ErrUnknownTag) {
		t.Fatalf("unknown tag: %v", err)
	}

	// Bob restarts: the replay is still rejected.
	bob.Close()
	bob2, err := Open(ctx, bob.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bob2.Close() })
	w.mu.Lock()
	w.nodes[bob2.Identity()] = bob2
	w.mu.Unlock()
	bob2.SetFrameSink(wireSink{w: w, from: bob2.Identity()})
	if err := bob2.handleBeaconFrame(f0, clk.Now()); !errors.Is(err, frame.ErrBeaconNotNewer) {
		t.Fatalf("replay after restart: %v", err)
	}

	// Alice removes Carol and rotates. A beacon still sealed under her old
	// key is accepted during the overlap, and not after it.
	k0 := ownPresenceKey(t, alice)
	if _, err := alice.RemoveBuddy(ctx, carol.Identity().String()); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ownPresenceKey(t, alice), k0) {
		t.Fatal("not rotated")
	}
	oldSender, err := frame.NewBeaconSender(alice.id, k0)
	if err != nil {
		t.Fatal(err)
	}
	sealOld := func(at time.Time) []byte {
		_, raw, _ := body.Marshal(&pb.Presence{State: pb.PresenceState_PRESENCE_STATE_ONLINE})
		in := frame.Inner{Type: frame.Presence, Time: frame.Timestamp(at), Body: raw}
		s, err := oldSender.Seal(in.Marshal())
		if err != nil {
			t.Fatal(err)
		}
		return s.Frame
	}
	at := clk.Now()
	if err := bob2.handleBeaconFrame(sealOld(at), at); err != nil {
		t.Fatalf("old key during the overlap: %v", err)
	}
	// Her new beacons are accepted.
	clk.Advance(time.Minute)
	if _, err := alice.SetPresence(ctx, Away, "brb"); err != nil {
		t.Fatal(err)
	}
	clk.Advance(BeaconMinGap)
	sent = rec.take()
	if len(sent) != 1 {
		t.Fatalf("%d beacons after the change", len(sent))
	}
	if err := bob2.handleBeaconFrame(sent[0].frame, clk.Now()); err != nil {
		t.Fatalf("new key: %v", err)
	}
	// The old key's overlap ends an hour after the rotation reached Bob.
	at = time.Now().Add(PresenceKeyOverlap + time.Minute)
	if err := bob2.handleBeaconFrame(sealOld(at), at); !errors.Is(err, frame.ErrUnknownTag) {
		t.Fatalf("old key after the overlap: %v", err)
	}

	// Bob blocks Alice: her beacons are ignored.
	if _, err := bob2.BlockBuddy(ctx, alice.Identity().String()); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SetPresence(ctx, Online, ""); err != nil {
		t.Fatal(err)
	}
	clk.Advance(BeaconMinGap)
	sent = rec.take()
	if len(sent) != 1 {
		t.Fatalf("%d beacons after the change", len(sent))
	}
	if err := bob2.handleBeaconFrame(sent[0].frame, clk.Now()); !errors.Is(err, frame.ErrUnknownTag) {
		t.Fatalf("blocked buddy's beacon: %v", err)
	}
	// Even with a table built before the block, delivery checks the state.
	if err := bob2.bcn.deliver(ctx, frame.Beacon{ID: aliceAtBob.ID}, clk.Now()); !errors.Is(err, errBeaconIgnored) {
		t.Fatalf("deliver to a blocked buddy: %v", err)
	}
	if b := mustBuddy(t, bob2, alice.Identity()); b.State != store.Blocked {
		t.Fatalf("state %s", b.State)
	}
}

// TestBeaconSchedule: with a sink attached, beacons go out on startup, on
// a change of our state (coalesced: one per BeaconMinGap, carrying the
// latest state, none if it ends up as it was), every BeaconInterval ±
// BeaconJitter while we're not signed off, and once more as OFFLINE when
// we sign off or shut down.
func TestBeaconSchedule(t *testing.T) {
	w := newWire(t)
	alice := w.add(nodeOpts{name: "Alice"})
	bob := w.add(nodeOpts{name: "Bob"})
	clk := newFakeBeaconClock()
	r := 0.0 // shortest periodic gap
	useFakeBeaconClock(alice, clk, &r)
	rec := &beaconRecorder{clk: clk}

	// No sink, no beacons; and none before we have a buddy.
	clk.Advance(2 * time.Hour)
	alice.setBeaconSink(rec)
	clk.Advance(time.Minute)
	if n := len(rec.take()); n != 0 {
		t.Fatalf("%d beacons with no buddy", n)
	}
	alice.setBeaconSink(nil)
	befriendWire(t, alice, bob)
	aliceKey := ownPresenceKey(t, alice)

	expect := func(what string, want int) []sentBeacon {
		t.Helper()
		got := rec.take()
		if len(got) != want {
			t.Fatalf("%s: %d beacons, want %d", what, len(got), want)
		}
		return got
	}
	state := func(s sentBeacon) *pb.Presence {
		t.Helper()
		_, p := openOwnBeacon(t, alice, aliceKey, s.frame, s.at)
		return p
	}

	// Startup.
	t0 := clk.Now()
	alice.setBeaconSink(rec)
	expect("before the clock runs", 0)
	clk.Advance(0)
	s := expect("startup", 1)
	if p := state(s[0]); p.GetState() != pb.PresenceState_PRESENCE_STATE_ONLINE || !s[0].at.Equal(t0) {
		t.Fatalf("startup beacon %v at %v", p, s[0].at)
	}

	// A burst of changes within the minimum gap: one beacon, at the end of
	// the gap, with the last state.
	clk.Advance(10 * time.Second)
	if _, err := alice.SetPresence(ctx, Away, "brb"); err != nil {
		t.Fatal(err)
	}
	clk.Advance(20 * time.Second)
	if _, err := alice.SetPresence(ctx, Online, ""); err != nil {
		t.Fatal(err)
	}
	clk.Advance(20 * time.Second)
	if _, err := alice.SetPresence(ctx, Away, "lunch"); err != nil {
		t.Fatal(err)
	}
	clk.Advance(9 * time.Second)
	expect("within the gap", 0)
	clk.Advance(time.Second)
	s = expect("after the gap", 1)
	p := state(s[0])
	if p.GetState() != pb.PresenceState_PRESENCE_STATE_AWAY || p.GetAwayRev() != presence.AwayRev("lunch") || !s[0].at.Equal(t0.Add(BeaconMinGap)) {
		t.Fatalf("change beacon %v at %v", p, s[0].at.Sub(t0))
	}
	t1 := s[0].at

	// Changes that end where they started send nothing.
	if _, err := alice.SetPresence(ctx, Online, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SetPresence(ctx, Away, "lunch"); err != nil {
		t.Fatal(err)
	}
	clk.Advance(BeaconMinGap)
	expect("a change undone", 0)

	// Periodic: the jitter's low end, then its high end.
	clk.Advance(t1.Add(BeaconInterval-BeaconJitter).Sub(clk.Now()) - time.Second)
	expect("before the first periodic", 0)
	r = 0.999999
	clk.Advance(time.Second)
	s = expect("first periodic", 1)
	if !s[0].at.Equal(t1.Add(BeaconInterval - BeaconJitter)) {
		t.Fatalf("periodic at %v", s[0].at.Sub(t1))
	}
	t2 := s[0].at
	clk.Advance(BeaconInterval + BeaconJitter - 2*time.Second)
	expect("before the second periodic", 0)
	clk.Advance(2 * time.Second)
	s = expect("second periodic", 1)
	if d := s[0].at.Sub(t2); d < BeaconInterval+BeaconJitter-time.Second || d > BeaconInterval+BeaconJitter {
		t.Fatalf("periodic gap %v", d)
	}
	if state(s[0]).GetState() != pb.PresenceState_PRESENCE_STATE_AWAY {
		t.Fatal("periodic beacon lost the state")
	}

	// Signing off: one OFFLINE beacon, then none while signed off.
	if _, err := alice.SetPresence(ctx, Offline, ""); err != nil {
		t.Fatal(err)
	}
	clk.Advance(BeaconMinGap)
	s = expect("sign-off", 1)
	if state(s[0]).GetState() != pb.PresenceState_PRESENCE_STATE_OFFLINE {
		t.Fatal("not an OFFLINE beacon")
	}
	clk.Advance(3 * time.Hour)
	expect("while signed off", 0)
	if _, err := alice.SetPresence(ctx, Online, ""); err != nil {
		t.Fatal(err)
	}
	clk.Advance(0)
	s = expect("signing back on", 1)
	if state(s[0]).GetState() != pb.PresenceState_PRESENCE_STATE_ONLINE {
		t.Fatal("not an ONLINE beacon")
	}

	// Timestamps strictly increase, even within one second.
	alice.bcn.sendMu.Lock()
	last := alice.bcn.lastTS
	alice.bcn.sendMu.Unlock()
	if _, err := alice.SetPresence(ctx, Away, "x"); err != nil {
		t.Fatal(err)
	}
	alice.bcn.send(ctx, rec, clk.Now(), true, false)
	s = expect("a forced send", 1)
	in, _ := openOwnBeacon(t, alice, aliceKey, s[0].frame, s[0].at)
	if in.Time != last+1 {
		t.Fatalf("timestamp %d after %d", in.Time, last)
	}

	// Shutting down sends the sign-off.
	alice.Close()
	s = expect("shutdown", 1)
	if state(s[0]).GetState() != pb.PresenceState_PRESENCE_STATE_OFFLINE {
		t.Fatal("shutdown beacon not OFFLINE")
	}
	if alice.Metrics().Value("openaim_beacons_sent_total", "result", "ok") != 8 {
		t.Fatalf("sent metric %v", alice.Metrics().Value("openaim_beacons_sent_total", "result", "ok"))
	}
}

// TestBeaconIPLost: losing IP to a buddy sends one beacon, as soon as
// BeaconMinGap allows, saying the same as the last one; losses within
// BeaconIPLossGap of it send nothing more, however often IP flaps; one
// after the gap sends another. Without a sink nothing is sent, and the gap
// isn't taken.
func TestBeaconIPLost(t *testing.T) {
	w := newWire(t)
	alice := w.add(nodeOpts{name: "Alice"})
	bob := w.add(nodeOpts{name: "Bob"})
	befriendWire(t, alice, bob)
	aliceKey := ownPresenceKey(t, alice)
	clk := newFakeBeaconClock()
	r := 0.5
	useFakeBeaconClock(alice, clk, &r)
	rec := &beaconRecorder{clk: clk}
	expect := func(what string, want int) []sentBeacon {
		t.Helper()
		got := rec.take()
		if len(got) != want {
			t.Fatalf("%s: %d beacons, want %d", what, len(got), want)
		}
		return got
	}

	// No radio: nothing, now or once one is attached.
	alice.bcn.ipLost()
	clk.Advance(time.Minute)
	alice.setBeaconSink(rec)
	clk.Advance(0)
	expect("startup", 1)

	// Lost within the minimum gap of the startup beacon: one beacon, at
	// the end of the gap, though nothing changed.
	t0 := clk.Now()
	clk.Advance(10 * time.Second)
	alice.bcn.ipLost()
	clk.Advance(49 * time.Second)
	expect("within the minimum gap", 0)
	clk.Advance(time.Second)
	s := expect("IP lost", 1)
	if !s[0].at.Equal(t0.Add(BeaconMinGap)) {
		t.Fatalf("sent %v after the startup beacon", s[0].at.Sub(t0))
	}
	if _, p := openOwnBeacon(t, alice, aliceKey, s[0].frame, s[0].at); p.GetState() != pb.PresenceState_PRESENCE_STATE_ONLINE {
		t.Fatalf("IP-lost beacon %v", p)
	}
	t1 := t0.Add(10 * time.Second) // when IP was lost

	// IP flaps: nothing more within the gap.
	for range 5 {
		clk.Advance(time.Minute)
		alice.bcn.ipLost()
	}
	clk.Advance(t1.Add(BeaconIPLossGap).Sub(clk.Now()) - time.Second)
	alice.bcn.ipLost()
	clk.Advance(time.Second)
	expect("flapping within the gap", 0)

	// After the gap: one more, at once (the last beacon was long ago).
	alice.bcn.ipLost()
	clk.Advance(0)
	expect("after the gap", 1)
	alice.bcn.ipLost()
	clk.Advance(BeaconMinGap)
	expect("again within the gap", 0)

	// The radio goes: losses send nothing, and take no gap.
	clk.Advance(BeaconIPLossGap)
	alice.setBeaconSink(nil)
	alice.bcn.ipLost()
	clk.Advance(BeaconMinGap)
	alice.setBeaconSink(rec)
	clk.Advance(0)
	expect("the radio back", 1)
	clk.Advance(BeaconMinGap)
	alice.bcn.ipLost()
	clk.Advance(0)
	expect("lost with the radio back", 1)
}
