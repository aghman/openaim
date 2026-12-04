package daemon

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/network"
	lpeer "github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/aghman/openaim/internal/daemon/nettest"
	"github.com/aghman/openaim/internal/presence"
	"github.com/aghman/openaim/internal/router"
	"github.com/aghman/openaim/internal/store"
	"github.com/aghman/openaim/internal/transport/mesh/meshtest"
)

// ipSwitch is a connection gater with a kill switch for a daemon's IP
// reachability: while on, it is nettest.RelayOnly (only the relay directly,
// everyone else through relay circuits); while cut, it refuses every
// connection with anyone but the relay, in both directions, so no buddy can
// reach the daemon over IP and it can reach none. The relay connection
// stays: it stands for the rest of the Internet, which the test doesn't
// need to wait for the daemon to find again (relay reservations back off
// for tens of seconds).
type ipSwitch struct {
	nettest.RelayOnly
	cut atomic.Bool
}

func (g *ipSwitch) InterceptPeerDial(p lpeer.ID) bool {
	return !g.cut.Load() || p == g.Allow
}

func (g *ipSwitch) InterceptAddrDial(p lpeer.ID, a ma.Multiaddr) bool {
	if g.cut.Load() && p != g.Allow {
		return false
	}
	return g.RelayOnly.InterceptAddrDial(p, a)
}

func (g *ipSwitch) InterceptAccept(c network.ConnMultiaddrs) bool {
	return !g.cut.Load() || !isCircuitAddr(c.RemoteMultiaddr())
}

func (g *ipSwitch) InterceptSecured(dir network.Direction, p lpeer.ID, c network.ConnMultiaddrs) bool {
	if g.cut.Load() && p != g.Allow {
		return false
	}
	return g.RelayOnly.InterceptSecured(dir, p, c)
}

func (g *ipSwitch) InterceptUpgraded(c network.Conn) (bool, control.DisconnectReason) {
	if g.cut.Load() && c.RemotePeer() != g.Allow {
		return false, 0
	}
	return true, 0
}

// cutIP takes d off IP: the switch refuses every new connection but the
// relay's, and d's connections with anyone else are closed, so its
// sessions go down.
func cutIP(t *testing.T, d *netDaemon, sw *ipSwitch) {
	t.Helper()
	sw.cut.Store(true)
	for _, c := range d.net.node.Host().Network().Conns() {
		if c.RemotePeer() != sw.Allow {
			c.Close()
		}
	}
}

// withRadio gives a daemon on the test network the radio fr, with
// radioNetwork's radio options.
func withRadio(fr *meshtest.FakeRadio) func(*NetworkOptions) {
	return func(o *NetworkOptions) { o.Radio = radioNetwork(fr).Radio }
}

// lastIM is the outgoing IM with text in from's history with to.
func lastIM(t *testing.T, from, to *netDaemon, text string) Message {
	t.Helper()
	h, err := from.History(ctx, to.Identity().String(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(h) - 1; i >= 0; i-- {
		if h[i].Direction == Outgoing && h[i].Text == text {
			return h[i]
		}
	}
	t.Fatalf("%s has no IM %q to %s", from.name, text, to.name)
	return Message{}
}

// imAcked sends an IM from from to to, and waits until to has it and from
// has it acked. It returns the route it was acked on.
func imAcked(t *testing.T, from, to *netDaemon, text string) string {
	t.Helper()
	i := from.mark()
	m, err := from.SendIM(ctx, to.Identity().String(), text)
	if err != nil {
		t.Fatal(err)
	}
	from.waitEvent(i, fmt.Sprintf("%q acked", text), updateOf(m, DeliveryAcked))
	waitUntil(t, to.name+" has "+text, func() bool { return received(t, to, from, text) > 0 })
	return lastIM(t, from, to, text).Route
}

// noOffline fails if d saw buddy k go offline in events from index from on.
func noOffline(t *testing.T, d *netDaemon, from int, k *netDaemon) {
	t.Helper()
	for _, e := range d.eventsSince(from) {
		if e.Kind == EventBuddyPresence && e.Buddy.Key == k.Identity() && e.BuddyPresence.State == Offline {
			t.Fatalf("%s saw %s go offline (%s)", d.name, k.name, e.BuddyPresence.Reason)
		}
	}
}

// both is the IM text from a or b, sent to the other.
func both(a, b *netDaemon, text string) (from, to *netDaemon) {
	if strings.HasPrefix(text, b.name) {
		return b, a
	}
	return a, b
}

// TestNetworkMeshFailover is the M2 exit scenario (design §14): a
// conversation continues when one side drops off IP and is only reachable
// by radio.
//
// Alice and Bob have IP (loopback, through the relay) and radios on one
// FakeMesh. They become buddies over IP and IM there; their REACH tells
// each the other's node. Bob's IP is cut: IMs both ways go by mesh DM and
// arrive once each; Bob stays online to Alice past the door-close grace and
// the heartbeat timeout, his mesh traffic and his beacon being proof of
// life; IMs still get through with 30% loss on the air; and an IM too long
// for the mesh waits for IP. Bob's IP comes back: the long IM goes over IP,
// and IMs prefer IP again. Last, with Bob's IP cut again and his node
// unknown, an IM goes by mesh broadcast.
func TestNetworkMeshFailover(t *testing.T) {
	m := meshtest.NewMesh(meshtest.MeshOptions{Seed: 7})
	t.Cleanup(m.Close)
	fa, fb := m.NewRadio(nodeA), m.NewRadio(nodeB)
	r := nettest.StartRelay(t, nil)
	sw := &ipSwitch{RelayOnly: nettest.RelayOnly{Allow: r.ID()}}
	// A dead IP route costs a message its send timeout before the mesh
	// takes it: keep it short.
	quick := func(o *NetworkOptions) { o.Sessions.SendTimeout, o.Sessions.OpenTimeout = time.Second, time.Second }
	const grace = 5 * time.Second
	a := newNetDaemon(t, "alice", r, withRadio(fa), quick, func(o *NetworkOptions) { o.PresenceGrace = grace })
	waitRadio(t, a, 1)
	b := newNetDaemon(t, "bob", r, withRadio(fb), quick, func(o *NetworkOptions) { o.Gater = sw })
	waitRadio(t, b, 1)

	// 1. Buddies over IP, IMs over IP.
	befriend(t, a, b)
	aid, bid := buddyID(t, b, a), buddyID(t, a, b)
	for _, rt := range []string{imAcked(t, a, b, "hi over IP"), imAcked(t, b, a, "hi back over IP")} {
		if rt != store.RouteRelay && rt != store.RouteDirect {
			t.Fatalf("an IM over IP went by %q", rt)
		}
	}
	// Each learns the other's node from their authenticated REACH, and the
	// radios hear each other's (as they would their NodeInfo).
	waitUntil(t, "each knows the other's node", func() bool {
		return a.net.rch.MeshRoute(bid, time.Now()).Node == nodeB && b.net.rch.MeshRoute(aid, time.Now()).Node == nodeA
	})
	hear(t, a, b, nodeA)
	hear(t, b, a, nodeB)
	if a.net.rch.MeshRoute(bid, time.Now()).State != router.MeshHeard || b.net.rch.MeshRoute(aid, time.Now()).State != router.MeshHeard {
		t.Fatal("the radios haven't heard each other")
	}
	if n := dataPackets(fa, nodeB) + dataPackets(fb, nodeA); n != 0 {
		t.Fatalf("%d DMs while IP was up", n)
	}
	ia := a.mark()

	// 2. Bob drops off IP. Alice sees his session go, and the door-close
	// grace starts, unless the beacon Bob sends on losing IP got to her
	// first (it waits until BeaconMinGap after his radio came up, so it
	// hardly ever does here; TestNetworkIPLossBeacon has it).
	bPeer := b.net.node.ID()
	cut := time.Now()
	cutIP(t, b, sw)
	waitUntil(t, "alice's session with bob down", func() bool {
		ps, ok := a.net.sess.Peer(bPeer)
		st, _ := a.net.pres.Buddy(b.Identity())
		return (!ok || !ps.Up) && !a.net.liveRoute(bid) && !st.Connected && (st.InGrace || !st.LiveHeard.IsZero())
	})
	st, _ := a.net.pres.Buddy(b.Identity())
	lastIP := st.LastHeard // Bob's last PRESENCE, over IP

	// 3. IMs go by mesh DM, and arrive once each. Bob's, fresh from the
	// mesh, proves he is there: the grace ends without a door close.
	if rt := imAcked(t, b, a, "bob over the air"); rt != store.RouteMesh {
		t.Fatalf("bob's IM went by %q", rt)
	}
	if st, _ := a.net.pres.Buddy(b.Identity()); st.InGrace || st.LiveHeard.IsZero() || st.State != presence.Online {
		t.Fatalf("bob at alice after his IM over the mesh: %+v", st)
	}
	if rt := imAcked(t, a, b, "alice: loud and clear"); rt != store.RouteMesh {
		t.Fatalf("alice's IM went by %q", rt)
	}
	if dataPackets(fa, nodeB) == 0 || dataPackets(fb, nodeA) == 0 {
		t.Fatal("no mesh DMs")
	}

	// With 30% loss on the air, the radios' retransmissions and the
	// router's DM retry get every IM through, once. A round that spends
	// its attempts waits for a reachability update: the beacons both send
	// every so often (here, every 2 s while waiting).
	m.SetLoss(nodeA, nodeB, 0.3)
	lost := m.Lost()
	var lossy []string
	for i := range 4 {
		for _, from := range []*netDaemon{a, b} {
			text := fmt.Sprintf("%s through the static %d", from.name, i)
			_, to := both(a, b, text)
			if _, err := from.SendIM(ctx, to.Identity().String(), text); err != nil {
				t.Fatal(err)
			}
			lossy = append(lossy, text)
		}
	}
	beaconed := time.Now()
	waitUntil(t, "every IM through the static acked", func() bool {
		for _, text := range lossy {
			if from, to := both(a, b, text); lastIM(t, from, to, text).State != store.Acked {
				if time.Since(beaconed) > 2*time.Second {
					sendBeaconNow(t, a)
					sendBeaconNow(t, b)
					beaconed = time.Now()
				}
				return false
			}
		}
		return true
	})
	for _, text := range lossy {
		from, to := both(a, b, text)
		waitUntil(t, to.name+" has "+text, func() bool { return received(t, to, from, text) > 0 })
		if n := received(t, to, from, text); n != 1 {
			t.Fatalf("%s has %q %d times", to.name, text, n)
		}
		if rt := lastIM(t, from, to, text).Route; rt != store.RouteMesh {
			t.Fatalf("%q went by %q", text, rt)
		}
	}
	m.SetLoss(nodeA, nodeB, 0)
	if m.Lost() == lost {
		t.Fatal("nothing was lost on the air")
	}

	// Bob is still online to Alice past the grace and the heartbeat
	// timeout after his last PRESENCE over IP, and his beacon is proof of
	// life too.
	waitUntil(t, "the grace and the heartbeat timeout to pass", func() bool {
		return time.Since(cut) > grace+time.Second && time.Since(lastIP) > a.opts.BuddyTimeout+time.Second
	})
	accepted := a.Metrics().Value("openaim_beacons_received_total", "result", "accepted")
	sendBeaconNow(t, b)
	waitUntil(t, "alice accepted bob's beacon", func() bool {
		return a.Metrics().Value("openaim_beacons_received_total", "result", "accepted") > accepted
	})
	if p := a.BuddyPresence(b.Identity()); p.State != Online {
		t.Fatalf("bob at alice after the cut: %+v", p)
	}
	noOffline(t, a, ia, b)

	// An IM too long for the mesh waits for IP.
	long := strings.Repeat("a long story ", 80)
	i := a.mark()
	lm, err := a.SendIM(ctx, b.Identity().String(), long)
	if err != nil || !lm.IPOnly {
		t.Fatalf("send %+v %v", lm, err)
	}
	a.waitEvent(i, "the long IM waiting for IP", func(e Event) bool {
		return e.Kind == EventMessageUpdated && e.Update.MsgID == lm.MsgID && e.Update.Waiting == WaitingIPOnly
	})
	if n := received(t, b, a, long); n != 0 {
		t.Fatal("an IP-only IM went by radio")
	}

	// 4. Bob's IP is back: the long IM goes over IP, and IMs prefer IP
	// again.
	sw.cut.Store(false)
	a.waitEvent(i, "the long IM acked", updateOf(lm, DeliveryAcked))
	if rt := lastIM(t, a, b, long).Route; rt != store.RouteRelay && rt != store.RouteDirect {
		t.Fatalf("the long IM went by %q", rt)
	}
	waitUntil(t, "bob has the long IM", func() bool { return received(t, b, a, long) > 0 })
	if n := received(t, b, a, long); n != 1 {
		t.Fatalf("bob has the long IM %d times", n)
	}
	waitUntil(t, "IP routes both ways", func() bool { return a.net.liveRoute(bid) && b.net.liveRoute(aid) })
	dms := dataPackets(fa, nodeB) + dataPackets(fb, nodeA)
	for _, rt := range []string{imAcked(t, a, b, "back on IP"), imAcked(t, b, a, "welcome back")} {
		if rt != store.RouteRelay && rt != store.RouteDirect {
			t.Fatalf("an IM after IP came back went by %q", rt)
		}
	}
	if got := dataPackets(fa, nodeB) + dataPackets(fb, nodeA); got != dms {
		t.Fatalf("%d DMs with IP back", got-dms)
	}
	noOffline(t, a, ia, b)

	// 5. Bob drops off IP again, and Alice has lost his node: her IM goes by
	// mesh broadcast, and his broadcast ACK delivers it.
	cutIP(t, b, sw)
	waitUntil(t, "alice's session with bob down", func() bool { return !a.net.liveRoute(bid) })
	a.net.rch.Forget(bid)
	if d := a.net.rch.MeshRoute(bid, time.Now()); d.State != router.MeshUnknown {
		t.Fatalf("bob's node after forgetting it: %+v", d)
	}
	bcasts := dataPackets(fa, 0xFFFFFFFF)
	if rt := imAcked(t, a, b, "anyone out there?"); rt != store.RouteMesh {
		t.Fatalf("the IM to an unknown node went by %q", rt)
	}
	if dataPackets(fa, 0xFFFFFFFF) == bcasts {
		t.Fatal("no broadcast")
	}
	if n := received(t, b, a, "anyone out there?"); n != 1 {
		t.Fatalf("bob has it %d times", n)
	}
	t.Logf("from the cut to the end: %v", time.Since(cut))
}

// beaconsOnClock moves d's beacon scheduler onto clk, dropping the change
// beacon pending, if any (the one for its radio's node, say), so that the
// next beacon is the periodic one, BeaconInterval ± BeaconJitter from
// now, unless something asks for one.
func beaconsOnClock(d *netDaemon, clk *fakeBeaconClock, r *float64) {
	useFakeBeaconClock(d.Node, clk, r)
	b := d.bcn
	b.mu.Lock()
	defer b.mu.Unlock()
	b.changed, b.force = false, false
	b.periodic = clk.Now().Add(b.jitteredLocked())
	b.stopTimerLocked()
	b.rescheduleLocked(clk.Now())
}

// ipLostAt is when d's beacons were last asked for by a loss of IP.
func ipLostAt(d *netDaemon) time.Time {
	d.bcn.mu.Lock()
	defer d.bcn.mu.Unlock()
	return d.bcn.ipLostAt
}

// lostIP waits until d's presence has buddy k's last session down, and d
// is done telling presence about it (sessionDownLocked returned).
func lostIP(t *testing.T, d, k *netDaemon) {
	t.Helper()
	waitUntil(t, d.name+" lost "+k.name+" on IP", func() bool {
		st, _ := d.net.pres.Buddy(k.Identity())
		return !st.Connected
	})
	d.net.sessPresMu.Lock() // the holder is done
	d.net.sessPresMu.Unlock()
}

// TestNetworkIPLossBeacon: when IP between two buddies with radios is
// lost, each sends a beacon, as soon as BeaconMinGap allows, so the other
// keeps them present by mesh: Alice, whose door-close grace for Bob had
// started, ends it on hearing his. IP coming back and going again within
// BeaconIPLossGap sends no more.
func TestNetworkIPLossBeacon(t *testing.T) {
	m := meshtest.NewMesh(meshtest.MeshOptions{Seed: 11})
	t.Cleanup(m.Close)
	fa, fb := m.NewRadio(nodeA), m.NewRadio(nodeB)
	r := nettest.StartRelay(t, nil)
	sw := &ipSwitch{RelayOnly: nettest.RelayOnly{Allow: r.ID()}}
	quick := func(o *NetworkOptions) { o.Sessions.SendTimeout, o.Sessions.OpenTimeout = time.Second, time.Second }
	// A grace that doesn't end before the beacon is heard.
	long := func(o *NetworkOptions) { o.PresenceGrace = time.Minute }
	a := newNetDaemon(t, "alice", r, withRadio(fa), quick, long)
	waitRadio(t, a, 1)
	b := newNetDaemon(t, "bob", r, withRadio(fb), quick, long, func(o *NetworkOptions) { o.Gater = sw })
	waitRadio(t, b, 1)
	befriend(t, a, b)
	aid, bid := buddyID(t, b, a), buddyID(t, a, b)

	// Beacons run on clocks the test moves from here on, with none
	// pending, so neither has heard the other live on the mesh.
	ca, cb := newFakeBeaconClock(), newFakeBeaconClock()
	half := 0.5
	beaconsOnClock(a, ca, &half)
	beaconsOnClock(b, cb, &half)
	ca.Advance(BeaconMinGap)
	cb.Advance(BeaconMinGap)
	for _, x := range [][2]*netDaemon{{a, b}, {b, a}} {
		if st, _ := x[0].net.pres.Buddy(x[1].Identity()); !st.LiveHeard.IsZero() {
			t.Fatalf("%s heard %s live on the mesh before the cut: %+v", x[0].name, x[1].name, st)
		}
	}
	sent := func(d *netDaemon) float64 { return d.Metrics().Value("openaim_beacons_sent_total", "result", "ok") }
	heard := func(d *netDaemon) float64 {
		return d.Metrics().Value("openaim_beacons_received_total", "result", "accepted")
	}
	a0, b0, heardA := sent(a), sent(b), heard(a)
	if !ipLostAt(a).IsZero() || !ipLostAt(b).IsZero() {
		t.Fatal("IP lost before the cut")
	}

	// Bob drops off IP: each loses the other, and sends one beacon.
	cutIP(t, b, sw)
	lostIP(t, a, b)
	lostIP(t, b, a)
	if ipLostAt(a).IsZero() || ipLostAt(b).IsZero() {
		t.Fatal("losing IP asked for no beacon")
	}
	if st, _ := a.net.pres.Buddy(b.Identity()); !st.InGrace {
		t.Fatalf("bob at alice before his beacon: %+v", st)
	}
	ca.Advance(BeaconMinGap)
	cb.Advance(BeaconMinGap)
	if sent(a) != a0+1 || sent(b) != b0+1 {
		t.Fatalf("beacons sent: alice %v, bob %v", sent(a)-a0, sent(b)-b0)
	}
	waitUntil(t, "alice heard bob's beacon", func() bool { return heard(a) > heardA })
	if st, _ := a.net.pres.Buddy(b.Identity()); st.InGrace || st.LiveHeard.IsZero() || st.State != presence.Online {
		t.Fatalf("bob at alice after his beacon: %+v", st)
	}

	// IP comes back, and goes again: no more beacons within the gap.
	lostA, lostB := ipLostAt(a), ipLostAt(b)
	sw.cut.Store(false)
	waitUntil(t, "IP back both ways", func() bool {
		sa, _ := a.net.pres.Buddy(b.Identity())
		sb, _ := b.net.pres.Buddy(a.Identity())
		return a.net.liveRoute(bid) && b.net.liveRoute(aid) && sa.Connected && sb.Connected
	})
	cutIP(t, b, sw)
	lostIP(t, a, b)
	lostIP(t, b, a)
	ca.Advance(BeaconMinGap)
	cb.Advance(BeaconMinGap)
	if sent(a) != a0+1 || sent(b) != b0+1 || !ipLostAt(a).Equal(lostA) || !ipLostAt(b).Equal(lostB) {
		t.Fatalf("after a flap: alice sent %v, bob %v", sent(a)-a0, sent(b)-b0)
	}
	if p := a.BuddyPresence(b.Identity()); p.State != Online {
		t.Fatalf("bob at alice after the flap: %+v", p)
	}
}
