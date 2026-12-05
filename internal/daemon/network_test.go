package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	lpeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"

	"github.com/aghman/openaim/internal/body"
	"github.com/aghman/openaim/internal/daemon/nettest"
	"github.com/aghman/openaim/internal/identity"
	"github.com/aghman/openaim/internal/store"
	"github.com/aghman/openaim/internal/transport/ip"
	pb "github.com/aghman/openaim/internal/wirepb"
)

// testNetwork is short timings for daemons on loopback that may only reach
// each other through the relay.
func testNetwork(r *nettest.Relay) *NetworkOptions {
	return &NetworkOptions{
		Listen: []string{"/ip4/127.0.0.1/tcp/0"}, DHTMode: ip.DHTClient, DisableHolePunching: true,
		Gater: nettest.RelayOnly{Allow: r.ID()}, Resolver: nettest.Resolver(),
		RotationInterval: -1, RotationGrace: time.Second, ReservationTimeout: 5 * time.Second, DHTBootstrapTimeout: 3 * time.Second,
		AckTimeout: 300 * time.Millisecond, MaxRetryDelay: 2 * time.Second, AckDelay: 20 * time.Millisecond,
		HeartbeatInterval: time.Second, HeartbeatJitter: 100 * time.Millisecond, BuddyTimeout: 4 * time.Second,
		PresenceGrace: 2 * time.Second, PresenceRetry: 200 * time.Millisecond, SignOffTimeout: 2 * time.Second,
		PublishRetry: 300 * time.Millisecond, PublishPutInterval: -1,
		LookupMin: 300 * time.Millisecond, LookupMax: 2 * time.Second, LookupTimeout: 3 * time.Second,
		RedeliverInterval: time.Second,
		Sessions:          ip.SessionOptions{SendTimeout: 2 * time.Second, OpenTimeout: 2 * time.Second},
	}
}

// netDaemon is a daemon on the test network, recording its events.
type netDaemon struct {
	t    *testing.T
	name string
	dir  string
	opts *NetworkOptions
	*Node

	mu     sync.Mutex
	events []Event
	done   chan struct{}
}

// newNetDaemon initializes an identity in a new data dir with the relay in
// its network.json, and starts it with testNetwork's options, changed by
// each of tweak.
func newNetDaemon(t *testing.T, name string, r *nettest.Relay, tweak ...func(*NetworkOptions)) *netDaemon {
	t.Helper()
	dir := tempDir(t)
	c := initCfg(dir)
	c.BackupPath, c.BackupPassphrase = filepath.Join(tempDir(t), "backup"), backupPass
	if _, err := InitIdentity(ctx, c); err != nil {
		t.Fatal(err)
	}
	r.WriteNetworkJSON(t, dir)
	d := &netDaemon{t: t, name: name, dir: dir, opts: testNetwork(r)}
	for _, f := range tweak {
		f(d.opts)
	}
	d.start()
	t.Cleanup(d.stop)
	return d
}

func (d *netDaemon) start() {
	d.t.Helper()
	var log *slog.Logger
	if os.Getenv("OPENAIM_TEST_LOG") != "" {
		log = slog.New(slog.NewTextHandler(testWriter{d.t}, &slog.HandlerOptions{Level: slog.LevelDebug})).With("node", d.name)
	}
	n, err := Open(ctx, Config{DataDir: d.dir, Passphrase: testPass, KeystoreParams: fast, DisplayName: d.name,
		DisableHandleLoop: true, Network: d.opts, Logger: log})
	if err != nil {
		d.t.Fatal(err)
	}
	d.Node, d.done = n, make(chan struct{})
	sub := n.Subscribe()
	go func() {
		defer close(d.done)
		for e := range sub.C {
			d.mu.Lock()
			d.events = append(d.events, e)
			d.mu.Unlock()
		}
	}()
}

// stop closes the daemon (signing off) and waits for its events to end.
func (d *netDaemon) stop() {
	if d.Node == nil {
		return
	}
	d.Node.Close()
	<-d.done
	d.Node = nil
}

// waitEvent waits for an event from index from on that satisfies ok, and
// returns the index after it.
func (d *netDaemon) waitEvent(from int, what string, ok func(Event) bool) int {
	d.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		d.mu.Lock()
		for i := from; i < len(d.events); i++ {
			if ok(d.events[i]) {
				d.mu.Unlock()
				return i + 1
			}
		}
		n := len(d.events)
		d.mu.Unlock()
		if time.Now().After(deadline) {
			d.t.Fatalf("%s: timed out waiting for %s (%d events)", d.name, what, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (d *netDaemon) mark() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.events)
}

func (d *netDaemon) eventsSince(from int) []Event {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.events[from:])
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// presenceOf matches a presence event for buddy k reaching state st.
func presenceOf(k identity.PublicKey, st PresenceState) func(Event) bool {
	return func(e Event) bool {
		return e.Kind == EventBuddyPresence && e.Buddy.Key == k && e.BuddyPresence.State == st
	}
}

func updateOf(m Message, st DeliveryState) func(Event) bool {
	return func(e Event) bool {
		return e.Kind == EventMessageUpdated && e.Update.MsgID == m.MsgID && e.Update.State == st
	}
}

// befriend makes a and b buddies over the network: b adds a by a's invite
// link (its relay circuit contact hint), a accepts, and both see each other
// online.
func befriend(t *testing.T, a, b *netDaemon) {
	t.Helper()
	var inv CreatedInvite
	waitUntil(t, "a relay circuit contact hint", func() bool {
		var err error
		if inv, err = a.CreateInvite(InviteOptions{}); err != nil {
			t.Fatal(err)
		}
		return inv.Invite.Contact != ""
	})
	ia, ib := a.mark(), b.mark()
	if _, err := b.AddBuddyWith(ctx, AddBuddyOptions{Invite: inv.Link, Petname: a.name, Greeting: "hi from " + b.name}); err != nil {
		t.Fatal(err)
	}
	a.waitEvent(ia, "the buddy request", func(e Event) bool { return e.Kind == EventBuddyRequest && e.Buddy.Key == b.Identity() })
	if _, err := a.SetBuddyLabels(ctx, b.Identity().String(), &b.name, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := a.AcceptBuddy(ctx, b.name); err != nil {
		t.Fatal(err)
	}
	b.waitEvent(ib, "a accepted", func(e Event) bool {
		return e.Kind == EventBuddyChanged && e.Buddy.Key == a.Identity() && e.Buddy.State == store.Accepted
	})
	a.waitEvent(ia, "b online", presenceOf(b.Identity(), Online))
	b.waitEvent(ib, "a online", presenceOf(a.Identity(), Online))
}

// TestNetworkTwoDaemons is the M1 exit scenario on loopback (design §14):
// two daemons that can reach each other only through a relay become
// buddies by invite, see each other online, exchange acked IMs, see away
// and relay resets without flapping, survive a network key rotation, and
// see each other sign off.
func TestNetworkTwoDaemons(t *testing.T) {
	r := nettest.StartRelay(t, &relay.RelayLimit{Duration: 3 * time.Second, Data: 1 << 20})
	a, b := newNetDaemon(t, "alice", r), newNetDaemon(t, "bob", r)
	befriend(t, a, b)

	// IMs both ways, each acked.
	ia, ib := a.mark(), b.mark()
	m1, err := a.SendIM(ctx, "bob", "hey bob")
	if err != nil {
		t.Fatal(err)
	}
	b.waitEvent(ib, "IM from a", func(e Event) bool { return e.Kind == EventMessageReceived && e.Message.Text == "hey bob" })
	a.waitEvent(ia, "IM to b acked", updateOf(m1, DeliveryAcked))
	m2, err := b.SendIM(ctx, "alice", "hey alice")
	if err != nil {
		t.Fatal(err)
	}
	a.waitEvent(ia, "IM from b", func(e Event) bool { return e.Kind == EventMessageReceived && e.Message.Text == "hey alice" })
	b.waitEvent(ib, "IM to a acked", updateOf(m2, DeliveryAcked))
	h, err := a.History(ctx, "bob", 10)
	if err != nil || len(h) != 2 || h[0].Text != "hey bob" || h[0].State != store.Acked || h[1].Text != "hey alice" {
		t.Fatalf("a's history %+v %v", h, err)
	}

	// b goes away; a sees it, and fetches the away message.
	ia = a.mark()
	if _, err := b.SetPresence(ctx, Away, "gone fishing"); err != nil {
		t.Fatal(err)
	}
	a.waitEvent(ia, "b away", presenceOf(b.Identity(), Away))
	a.waitEvent(ia, "b's away message", func(e Event) bool {
		return e.Kind == EventBuddyPresence && e.BuddyPresence.AwayMessage == "gone fishing"
	})
	if p := a.BuddyPresence(b.Identity()); p.State != Away || p.AwayMessage != "gone fishing" {
		t.Fatalf("a shows b as %+v", p)
	}
	if _, err := b.SetPresence(ctx, Online, ""); err != nil {
		t.Fatal(err)
	}
	a.waitEvent(ia, "b back", presenceOf(b.Identity(), Online))

	// The relay cuts circuits every 3 s. Across several resets nobody is
	// shown offline, and IMs still get through.
	ia, ib = a.mark(), b.mark()
	disc := a.net.sess.Stats().Disconnects
	waitUntil(t, "two relay resets", func() bool { return a.net.sess.Stats().Disconnects >= disc+2 })
	m3, err := a.SendIM(ctx, "bob", "still there?")
	if err != nil {
		t.Fatal(err)
	}
	a.waitEvent(ia, "IM across resets acked", updateOf(m3, DeliveryAcked))
	for _, d := range []*netDaemon{a, b} {
		for _, e := range d.eventsSince(map[*netDaemon]int{a: ia, b: ib}[d]) {
			if e.Kind == EventBuddyPresence && e.BuddyPresence.State == Offline {
				t.Fatalf("%s saw %s go offline across a relay reset (%s)", d.name, e.Buddy.Petname, e.BuddyPresence.Reason)
			}
		}
	}

	// a's network key rotates: b moves to the new peer ID without a
	// door close, finds it through the rendezvous record too, and IMs work.
	ia, ib = a.mark(), b.mark()
	old := a.Network().PeerID
	if err := a.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	now := a.Network().PeerID
	if now == old {
		t.Fatal("rotation kept the peer ID")
	}
	waitUntil(t, "b routes to a's new peer ID", func() bool {
		rt, ok := b.net.routeOf(mustBuddy(t, b.Node, a.Identity()).ID)
		return ok && rt.Peer == now
	})
	waitUntil(t, "a's rendezvous record names the new peer ID", func() bool {
		ai, err := b.LookupBuddy(ctx, "alice")
		return err == nil && ai.Found && ai.Err == nil && ai.Record.ID == now
	})
	m4, err := b.SendIM(ctx, "alice", "new phone who dis")
	if err != nil {
		t.Fatal(err)
	}
	b.waitEvent(ib, "IM after rotation acked", updateOf(m4, DeliveryAcked))
	time.Sleep(2 * time.Second) // past the old host's retirement
	for _, e := range b.eventsSince(ib) {
		if e.Kind == EventBuddyPresence && e.BuddyPresence.State == Offline {
			t.Fatalf("b saw a go offline across the rotation (%s)", e.BuddyPresence.Reason)
		}
	}
	_ = ia

	// b signs off: a sees the door close.
	ia = a.mark()
	bKey := b.Identity()
	b.stop()
	i := a.waitEvent(ia, "b offline", presenceOf(bKey, Offline))
	e := a.eventsSince(i - 1)[0]
	if !e.BuddyPresence.DoorClose() || e.BuddyPresence.Reason != "signed-off" {
		t.Fatalf("b went offline with %+v", e.BuddyPresence)
	}
	if st := a.Network(); st.Online != 0 {
		t.Fatalf("a still shows %d buddies online", st.Online)
	}
	fmt.Fprintln(testWriter{t}, "a's network:", a.Network().PeerID, a.Network().Generation)
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) { w.t.Log(string(p)); return len(p), nil }

// TestNetworkRestart: daemons restarted mid-conversation come back with new
// peer IDs and stale addresses for each other. They find each other again
// through rendezvous records, the IM queued before the restart is
// delivered and acked by the resumed router, and presence resumes.
func TestNetworkRestart(t *testing.T) {
	r := nettest.StartRelay(t, nil)
	a, b := newNetDaemon(t, "alice", r), newNetDaemon(t, "bob", r)
	befriend(t, a, b)
	aKey, bKey := a.Identity(), b.Identity()

	// a signs off; b queues an IM it can't deliver.
	ib := b.mark()
	a.stop()
	b.waitEvent(ib, "a offline", presenceOf(aKey, Offline))
	m, err := b.SendIM(ctx, "alice", "you there?")
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := b.History(ctx, "alice", 1); h[0].State != store.Queued {
		t.Fatalf("IM to a stopped daemon is %s", h[0].State)
	}

	// Both restart, b first, each with a new peer ID: neither has a
	// current address for the other.
	bPeer := b.Network().PeerID
	b.stop()
	b.start()
	if b.Network().PeerID == bPeer {
		t.Fatal("restart kept the peer ID")
	}
	a.start()

	a.waitEvent(0, "the queued IM", func(e Event) bool { return e.Kind == EventMessageReceived && e.Message.MsgID == m.MsgID })
	b.waitEvent(0, "the queued IM acked", updateOf(m, DeliveryAcked))
	a.waitEvent(0, "b online", presenceOf(bKey, Online))
	b.waitEvent(0, "a online", presenceOf(aKey, Online))
	if h, err := b.History(ctx, "alice", 1); err != nil || h[0].State != store.Acked {
		t.Fatalf("after the restart: %+v %v", h, err)
	}
}

// TestNetworkDoorClose: a buddy whose network vanishes without signing off
// (a crash, a pulled cable) is shown offline once the grace period passes
// without a session coming back.
//
// Two things used to let the heartbeat timeout win instead, under load:
//   - a PRESENCE from b still on its way when b's network went: a applying
//     it after the session went down cancelled the grace, so only the
//     timeout was left. The tracker no longer lets a PRESENCE cancel the
//     grace with no session up (openaim-nxb.63,
//     TestNetworkDoorClosePresenceInFlight); this test still lets every
//     PRESENCE b sent land first, so it covers the plain crash only.
//   - the timeout (4s from b's last PRESENCE) is only ~1s behind the grace
//     (2s from a noticing the session down), so noticing slowly lost the
//     race. a's timeout is raised well clear of it.
func TestNetworkDoorClose(t *testing.T) {
	r := nettest.StartRelay(t, nil)
	const buddyTimeout = 15 * time.Second
	a := newNetDaemon(t, "alice", r, func(o *NetworkOptions) { o.BuddyTimeout = buddyTimeout })
	b := newNetDaemon(t, "bob", r, func(o *NetworkOptions) { o.HeartbeatInterval, o.BuddyTimeout = time.Hour, 3*time.Hour })
	befriend(t, a, b)

	// Nothing from b in flight: every PRESENCE b sent, applied (or found
	// stale) by a. b sends no more on its own: no heartbeats.
	if err := b.net.pres.WaitSent(ctx); err != nil {
		t.Fatal(err)
	}
	sent := b.net.pres.Stats().Sent
	waitUntil(t, "a to take every PRESENCE b sent", func() bool {
		st := a.net.pres.Stats()
		return st.Received+st.Stale >= sent
	})

	ia := a.mark()
	start := time.Now()
	b.net.sess.Close() // no OFFLINE presence goes out
	b.net.node.Close()
	i := a.waitEvent(ia, "bob offline", presenceOf(b.Identity(), Offline))
	e := a.eventsSince(i - 1)[0]
	if !e.BuddyPresence.DoorClose() || e.BuddyPresence.Reason != "door-close" {
		t.Fatalf("bob went offline with %+v (%d PRESENCE sent, a has %+v)", e.BuddyPresence, sent, a.net.pres.Stats())
	}
	if d := time.Since(start); d < a.opts.PresenceGrace {
		t.Fatalf("offline after %v, before the %v grace", d, a.opts.PresenceGrace)
	}
}

// TestNetworkDoorClosePresenceInFlight: a buddy crashes with a PRESENCE on
// its way to us, which we take only after their session went down. Its
// state is shown, but it doesn't cancel the door-close grace: the buddy is
// shown offline when the grace ends, not at the heartbeat timeout
// (openaim-nxb.63).
func TestNetworkDoorClosePresenceInFlight(t *testing.T) {
	r := nettest.StartRelay(t, nil)
	const buddyTimeout = 30 * time.Second
	a := newNetDaemon(t, "alice", r, func(o *NetworkOptions) { o.BuddyTimeout = buddyTimeout })
	b := newNetDaemon(t, "bob", r, func(o *NetworkOptions) { o.HeartbeatInterval, o.BuddyTimeout = time.Hour, 3*time.Hour })
	befriend(t, a, b)
	if err := b.net.pres.WaitSent(ctx); err != nil {
		t.Fatal(err)
	}
	sent := b.net.pres.Stats().Sent
	waitUntil(t, "a to take every PRESENCE b sent", func() bool {
		st := a.net.pres.Stats()
		return st.Received+st.Stale >= sent
	})

	// The PRESENCE in flight: AWAY, sealed by b before it crashes, from
	// b's peer.
	ct, raw, err := body.Marshal(&pb.Presence{State: pb.PresenceState_PRESENCE_STATE_AWAY})
	if err != nil {
		t.Fatal(err)
	}
	bKey := b.Identity()
	frames, err := b.net.seal(a.Identity(), ct, raw, b.net.nextSeq())
	if err != nil {
		t.Fatal(err)
	}
	bPeer := b.net.node.ID()

	ia := a.mark()
	start := time.Now()
	b.net.sess.Close() // no OFFLINE presence goes out
	b.net.node.Close()
	waitUntil(t, "a to see b's session down", func() bool {
		st, _ := a.net.pres.Buddy(bKey)
		return st.InGrace
	})
	// As the inbound loop would hand it over, from the session with b.
	for _, f := range frames {
		if _, err := a.handleFrame(ctx, "ip", bPeer, f); err != nil {
			t.Fatal(err)
		}
	}
	a.waitEvent(ia, "bob away", presenceOf(bKey, Away))
	if st, _ := a.net.pres.Buddy(bKey); !st.InGrace || st.Connected {
		t.Fatalf("after the in-flight PRESENCE a has %+v", st)
	}
	i := a.waitEvent(ia, "bob offline", presenceOf(bKey, Offline))
	e := a.eventsSince(i - 1)[0]
	if !e.BuddyPresence.DoorClose() || e.BuddyPresence.Reason != "door-close" {
		t.Fatalf("bob went offline with %+v", e.BuddyPresence)
	}
	if d := time.Since(start); d < a.opts.PresenceGrace || d >= buddyTimeout {
		t.Fatalf("offline after %v: want the %v grace, before the %v timeout", d, a.opts.PresenceGrace, buddyTimeout)
	}
}

// TestNetworkSessionDownBetweenCheckAndTell: attributing a peer finds its
// session up and tells presence; the session going down in between must
// still reach presence after that, not before it, or presence goes on
// thinking a dead session is up (openaim-nxb.64). The hooks force the
// interleaving: b's network goes once a has found the session up, and a's
// session event loop has taken the Down before a tells presence.
func TestNetworkSessionDownBetweenCheckAndTell(t *testing.T) {
	r := nettest.StartRelay(t, nil)
	long := func(o *NetworkOptions) { o.PresenceGrace, o.BuddyTimeout = time.Minute, 3*time.Minute }
	a, b := newNetDaemon(t, "alice", r, long), newNetDaemon(t, "bob", r, long)
	befriend(t, a, b)
	bKey, bPeer := b.Identity(), b.net.node.ID()
	id := mustBuddy(t, a.Node, bKey).ID
	waitUntil(t, "a's session with b up and told", func() bool {
		ps, ok := a.net.sess.Peer(bPeer)
		st, _ := a.net.pres.Buddy(bKey)
		return ok && ps.Up && st.Connected
	})

	taken := make(chan struct{})
	var takenOnce sync.Once
	onEvent := func(e ip.SessionEvent) {
		if e.Peer == bPeer && !e.Up {
			takenOnce.Do(func() { close(taken) })
		}
	}
	a.net.onSessionEvent.Store(&onEvent)
	var fired atomic.Bool
	onChecked := func(p lpeer.ID) {
		if p != bPeer || !fired.CompareAndSwap(false, true) {
			return
		}
		b.net.sess.Close()
		b.net.node.Close()
		select {
		case <-taken:
		case <-time.After(20 * time.Second):
			t.Error("a's session event loop never took the Down")
		}
		// A loop not ordered with us handles the Down now.
		time.Sleep(200 * time.Millisecond)
	}
	a.net.onSessionChecked.Store(&onChecked)
	a.net.attribute(id, bKey, bPeer, false)
	if !fired.Load() {
		t.Fatal("attribute didn't find the session up")
	}
	waitUntil(t, "a's presence to see b's session down", func() bool {
		st, _ := a.net.pres.Buddy(bKey)
		return !st.Connected && st.InGrace
	})
}

// openStranger opens a /openaim/msg/1 stream to d through the relay from a
// new host that is no buddy of d's, so d has a session up with it. Closing
// the host takes the session down.
func openStranger(t *testing.T, d *netDaemon) host.Host {
	t.Helper()
	h, err := ip.NewHost(ip.HostOptions{Listen: []string{"/ip4/127.0.0.1/tcp/0"}, Resolver: nettest.Resolver()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	st := d.Network()
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := h.Connect(cctx, lpeer.AddrInfo{ID: st.PeerID, Addrs: st.Circuits}); err != nil {
		t.Fatal(err)
	}
	ns, err := h.NewStream(network.WithAllowLimitedConn(cctx, "test"), st.PeerID, ip.MsgProtocol)
	if err != nil {
		t.Fatal(err)
	}
	// A frame d drops (it isn't one of ours) gets the stream negotiated.
	if err := ip.WriteFrame(ns, []byte{0xFF}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the stranger's session up", func() bool {
		ps, ok := d.net.sess.Peer(h.ID())
		return ok && ps.Up
	})
	return h
}

// TestNetworkSessionDownDropped: the session event queue is full when a
// buddy's session goes down, so ip.Sessions drops the Down. The daemon
// notices the drop and resyncs with the sessions that are up: presence
// still starts the door-close grace and shows the buddy offline at its
// end, not at the heartbeat timeout (openaim-nxb.67). The queue holds one
// event; a's session event loop is held on one stranger's Down while
// another's fills the queue, then b's network goes.
func TestNetworkSessionDownDropped(t *testing.T) {
	r := nettest.StartRelay(t, nil)
	const buddyTimeout = 30 * time.Second
	a := newNetDaemon(t, "alice", r, func(o *NetworkOptions) {
		o.BuddyTimeout = buddyTimeout
		o.Sessions.EventQueueLen = 1
	})
	b := newNetDaemon(t, "bob", r, func(o *NetworkOptions) { o.HeartbeatInterval, o.BuddyTimeout = time.Hour, 3*time.Hour })
	befriend(t, a, b)
	bKey, bPeer := b.Identity(), b.net.node.ID()
	waitUntil(t, "a's session with b up and told", func() bool {
		ps, ok := a.net.sess.Peer(bPeer)
		st, _ := a.net.pres.Buddy(bKey)
		return ok && ps.Up && st.Connected
	})

	var mu sync.Mutex
	var seen []ip.SessionEvent
	var hold lpeer.ID
	held, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) }) // before the daemons stop
	onEvent := func(e ip.SessionEvent) {
		mu.Lock()
		seen = append(seen, e)
		h := hold
		mu.Unlock()
		if h != "" && e.Peer == h && !e.Up {
			close(held)
			<-release
		}
	}
	a.net.onSessionEvent.Store(&onEvent)
	tookUp := func(p lpeer.ID) bool {
		mu.Lock()
		defer mu.Unlock()
		return slices.ContainsFunc(seen, func(e ip.SessionEvent) bool { return e.Peer == p && e.Up })
	}
	s1, s2 := openStranger(t, a), openStranger(t, a)
	waitUntil(t, "a's loop to take the strangers' Ups", func() bool { return tookUp(s1.ID()) && tookUp(s2.ID()) })

	// The loop holds on s1's Down; s2's fills the queue.
	mu.Lock()
	hold = s1.ID()
	mu.Unlock()
	s1.Close()
	select {
	case <-held:
	case <-time.After(20 * time.Second):
		t.Fatal("a's loop never took s1's Down")
	}
	s2.Close()
	waitUntil(t, "s2's session down", func() bool {
		ps, ok := a.net.sess.Peer(s2.ID())
		return !ok || !ps.Up
	})
	drops := a.net.sess.Stats().EventDrops
	ia := a.mark()
	start := time.Now()
	// b's node goes before its sessions (no OFFLINE presence goes out
	// either way), so a, which keeps b, has no host of b's left to redial.
	// (A host that is up but no longer speaks /openaim/msg/1 gives no Up
	// either since openaim-nxb.69.)
	b.net.node.Close()
	b.net.sess.Close()
	waitUntil(t, "a's session with b down", func() bool {
		ps, ok := a.net.sess.Peer(bPeer)
		return !ok || !ps.Up
	})
	if d := a.net.sess.Stats().EventDrops; d == drops {
		t.Fatal("b's Down was not dropped")
	}
	mu.Lock()
	released := len(seen)
	mu.Unlock()
	releaseOnce.Do(func() { close(release) })

	i := a.waitEvent(ia, "bob offline", presenceOf(bKey, Offline))
	e := a.eventsSince(i - 1)[0]
	if !e.BuddyPresence.DoorClose() || e.BuddyPresence.Reason != "door-close" {
		t.Fatalf("bob went offline with %+v", e.BuddyPresence)
	}
	if d := time.Since(start); d < a.opts.PresenceGrace || d >= buddyTimeout {
		t.Fatalf("offline after %v: want the %v grace, before the %v timeout", d, a.opts.PresenceGrace, buddyTimeout)
	}
	mu.Lock()
	defer mu.Unlock()
	// The first event for b the loop takes after the release, if any, is
	// not a Down: the dropped one wasn't delivered after all. A Down after
	// an Up is a later session's, and no matter.
	after := seen[released:]
	if i := slices.IndexFunc(after, func(e ip.SessionEvent) bool { return e.Peer == bPeer }); i >= 0 && !after[i].Up {
		t.Fatal("a's loop took b's Down: nothing was resynced")
	}
	// The reach table was resynced too: no live route to b.
	if a.net.liveRoute(mustBuddy(t, a.Node, bKey).ID) {
		t.Fatal("a still has a live route to b")
	}
}

// TestNetworkEvictedPeerSessionDown: a buddy's peer that is pushed out of
// the maxPeersPerBuddy they are remembered with while its session is up
// (and it isn't the one we keep) is no longer attributed to them, so the
// session event loop would never tell presence it went down. Presence is
// told it is down for them when it is evicted: the door-close grace starts
// and ends on time, and the real Down later is harmless (openaim-nxb.67).
func TestNetworkEvictedPeerSessionDown(t *testing.T) {
	r := nettest.StartRelay(t, nil)
	const buddyTimeout = 30 * time.Second
	a := newNetDaemon(t, "alice", r, func(o *NetworkOptions) { o.BuddyTimeout = buddyTimeout })
	b := newNetDaemon(t, "bob", r, func(o *NetworkOptions) { o.HeartbeatInterval, o.BuddyTimeout = time.Hour, 3*time.Hour })
	befriend(t, a, b)
	bKey, bPeer := b.Identity(), b.net.node.ID()
	id := mustBuddy(t, a.Node, bKey).ID
	waitUntil(t, "a's session with b up and told", func() bool {
		ps, ok := a.net.sess.Peer(bPeer)
		st, _ := a.net.pres.Buddy(bKey)
		return ok && ps.Up && st.Connected
	})
	// Every PRESENCE b sent taken first: none arrives after the eviction.
	if err := b.net.pres.WaitSent(ctx); err != nil {
		t.Fatal(err)
	}
	sent := b.net.pres.Stats().Sent
	waitUntil(t, "a to take every PRESENCE b sent", func() bool {
		st := a.net.pres.Stats()
		return st.Received+st.Stale >= sent
	})

	// a stops keeping b's peer (as when b moves to a new one) with its
	// session still up, and maxPeersPerBuddy newer peers are attributed to
	// b (from b's REACH, say).
	//
	// a attributes b's peer to b again by itself meanwhile, now and then:
	// sending b its heartbeat PRESENCE, taking b's answering BUDDY_ACCEPT
	// and its REACH late, hearing an ACK from b (which keeps the peer
	// again, too). Each makes the peer b's newest again, or the one a
	// keeps: it is rightly not evicted, or is attributed to b again (and up
	// for b in presence) right after. So if what we see is wrong, and b's
	// peers have that peer again (attribute puts it there, and keeps it,
	// before it touches peerOf or presence), it was attributed again during
	// the try: try again, with newer peers. A peer evicted for good is not
	// among them (a kept one is never pushed off: openaim-nxb.71).
	ia := a.mark()
	var start time.Time
	for try := 0; ; try++ {
		a.net.mu.Lock()
		delete(a.net.kept, bKey)
		a.net.mu.Unlock()
		start = time.Now()
		for i := range maxPeersPerBuddy {
			p, err := lpeer.Decode(testPeerID(t, byte(100+try*maxPeersPerBuddy+i)))
			if err != nil {
				t.Fatal(err)
			}
			a.net.attribute(id, bKey, p, false)
		}
		a.net.mu.Lock()
		_, still := a.net.peerOf[bPeer]
		a.net.mu.Unlock()
		st, _ := a.net.pres.Buddy(bKey)
		if !still && !st.Connected && st.InGrace {
			break
		}
		a.net.mu.Lock()
		again := slices.Contains(a.net.peers[bKey], bPeer)
		a.net.mu.Unlock()
		switch {
		case again && try < 9:
			t.Logf("b's peer was attributed again during try %d; trying again", try)
			continue
		case still:
			t.Fatal("b's peer was not evicted")
		}
		t.Fatalf("after the eviction presence has %+v (%d sessions)", st, len(a.net.pres.SessionPeers()[bKey]))
	}
	if ps, ok := a.net.sess.Peer(bPeer); !ok || !ps.Up {
		t.Fatal("b's session went down meanwhile")
	}

	// The real Down: not b's any more, nothing to tell.
	b.net.sess.Close()
	b.net.node.Close()
	i := a.waitEvent(ia, "bob offline", presenceOf(bKey, Offline))
	e := a.eventsSince(i - 1)[0]
	if !e.BuddyPresence.DoorClose() || e.BuddyPresence.Reason != "door-close" {
		t.Fatalf("bob went offline with %+v", e.BuddyPresence)
	}
	if d := time.Since(start); d < a.opts.PresenceGrace || d >= buddyTimeout {
		t.Fatalf("offline after %v: want the %v grace, before the %v timeout", d, a.opts.PresenceGrace, buddyTimeout)
	}
	if ps := a.net.pres.SessionPeers()[bKey]; len(ps) != 0 {
		t.Fatalf("presence still has %d sessions with b", len(ps))
	}
}

// TestNetworkPeerMovedToAnotherBuddy: a peer with a session up that comes
// to be attributed to another buddy is down for the first one in presence
// (its Down would go to the other one only) and up for the other.
func TestNetworkPeerMovedToAnotherBuddy(t *testing.T) {
	r := nettest.StartRelay(t, nil)
	long := func(o *NetworkOptions) { o.PresenceGrace, o.BuddyTimeout = time.Minute, 3*time.Minute }
	a, b := newNetDaemon(t, "alice", r, long), newNetDaemon(t, "bob", r, long)
	befriend(t, a, b)
	bKey, bPeer := b.Identity(), b.net.node.ID()
	waitUntil(t, "a's session with b up and told", func() bool {
		ps, ok := a.net.sess.Peer(bPeer)
		st, _ := a.net.pres.Buddy(bKey)
		return ok && ps.Up && st.Connected
	})
	other := peer(t, 42).Public()
	if err := a.net.pres.AddBuddy(other); err != nil {
		t.Fatal(err)
	}
	a.net.attribute(0, other, bPeer, false)
	got := a.net.pres.SessionPeers()
	if len(got[bKey]) != 0 || !slices.Equal(got[other], []string{string(bPeer)}) {
		t.Fatalf("presence has %d sessions with b and %d with the other buddy", len(got[bKey]), len(got[other]))
	}
	if st, _ := a.net.pres.Buddy(bKey); st.Connected || !st.InGrace {
		t.Fatalf("b in presence: %+v", st)
	}
}

// TestNetworkKeptPeerEvictedOnceUnkept: the peer a keeps a session with
// stays among the buddy's peers however many newer ones are attributed (its
// session stays up, and presence has it), and once a stops keeping it (a
// newer peer kept, or the buddy shown offline) newer peers evict it like
// any other: it leaves peerOf, and presence has it down for the buddy
// (openaim-nxb.71). It used to be pushed off the buddy's peers while kept
// and then stay in peerOf until the buddy was forgotten.
func TestNetworkKeptPeerEvictedOnceUnkept(t *testing.T) {
	for _, tc := range []struct {
		name string
		// unkeep stops a keeping b's peer, newer attributing a newer
		// peer to b (live: heard on it), and evicts it.
		unkeep func(a *netDaemon, k identity.PublicKey, newer func(live bool))
	}{
		{"newer kept", func(_ *netDaemon, _ identity.PublicKey, newer func(bool)) {
			newer(true)
		}},
		{"went offline", func(a *netDaemon, k identity.PublicKey, newer func(bool)) {
			a.net.wentOffline(k)
			for range maxPeersPerBuddy {
				newer(false)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := nettest.StartRelay(t, nil)
			quiet := func(o *NetworkOptions) { o.HeartbeatInterval, o.BuddyTimeout = time.Hour, 3*time.Hour }
			a, b := newNetDaemon(t, "alice", r, quiet), newNetDaemon(t, "bob", r, quiet)
			befriend(t, a, b)
			bKey, bPeer := b.Identity(), b.net.node.ID()
			id := mustBuddy(t, a.Node, bKey).ID
			waitUntil(t, "a's session with b up and told", func() bool {
				ps, ok := a.net.sess.Peer(bPeer)
				st, _ := a.net.pres.Buddy(bKey)
				return ok && ps.Up && st.Connected
			})
			next := byte(150)
			newer := func(live bool) {
				p, err := lpeer.Decode(testPeerID(t, next))
				if err != nil {
					t.Fatal(err)
				}
				next++
				a.net.attribute(id, bKey, p, live)
			}
			// peers returns b's peers, whether peerOf names b for b's
			// peer, and whom a keeps for b, once it has checked that every
			// peer peerOf names b for is among b's peers.
			peers := func() (ps []lpeer.ID, attributed bool, kept lpeer.ID) {
				t.Helper()
				a.net.mu.Lock()
				defer a.net.mu.Unlock()
				ps = slices.Clone(a.net.peers[bKey])
				for p, k := range a.net.peerOf {
					if k == bKey && !slices.Contains(ps, p) {
						t.Fatalf("peerOf names b for %s, not among b's peers %v", p, ps)
					}
				}
				return ps, a.net.peerOf[bPeer] == bKey, a.net.kept[bKey]
			}

			// a attributes b's peer to b again by itself now and then (see
			// TestNetworkEvictedPeerSessionDown), which rightly keeps it
			// from being evicted: then try again.
			for try := 0; ; try++ {
				a.net.attribute(id, bKey, bPeer, true) // kept
				for range maxPeersPerBuddy {
					newer(false)
				}
				ps, attributed, kept := peers()
				if kept != bPeer || !attributed || !slices.Contains(ps, bPeer) || len(ps) != maxPeersPerBuddy {
					t.Fatalf("after %d newer peers: b's peers %v, b's peer attributed %v, kept %q", maxPeersPerBuddy, ps, attributed, kept)
				}
				if s, ok := a.net.sess.Peer(bPeer); !ok || !s.Up {
					t.Fatal("the kept session went down")
				}
				if st, _ := a.net.pres.Buddy(bKey); !st.Connected {
					t.Fatalf("b in presence with its peer kept: %+v", st)
				}

				tc.unkeep(a, bKey, newer)
				// Presence first: if b's peer is attributed again after
				// this, peerOf names b for it below.
				sessions := a.net.pres.SessionPeers()[bKey]
				st, _ := a.net.pres.Buddy(bKey)
				ps, attributed, kept = peers()
				if kept == bPeer {
					t.Fatal("b's peer still kept")
				}
				if !attributed {
					if slices.Contains(sessions, string(bPeer)) || st.Connected {
						t.Fatalf("b's peer evicted, but presence has %v for b (%+v)", sessions, st)
					}
					return
				}
				if try < 9 {
					t.Logf("b's peer was attributed again during try %d; trying again", try)
					continue
				}
				t.Fatalf("b's peer not evicted: b's peers %v", ps)
			}
		})
	}
}
