package daemon

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aghman/openaim/internal/daemon/nettest"
	meshpb "github.com/aghman/openaim/internal/meshpb"
	"github.com/aghman/openaim/internal/router"
	"github.com/aghman/openaim/internal/store"
	"github.com/aghman/openaim/internal/transport/ip"
	"github.com/aghman/openaim/internal/transport/mesh"
	"github.com/aghman/openaim/internal/transport/mesh/meshtest"
)

// Daemons with Meshtastic radios on a FakeMesh and no IP route between
// them: they listen on loopback, but every dial is refused, so IP sends
// fail at once and the router goes on to the mesh. Buddy requests and
// accepts travel on the in-memory wire.

const (
	nodeA uint32 = 0xA1A1A1A1
	nodeB uint32 = 0xB2B2B2B2
)

// radioNetwork is short timings, no IP connectivity and, with fr, the
// radio fr.
func radioNetwork(fr *meshtest.FakeRadio) *NetworkOptions {
	o := &NetworkOptions{
		Listen: []string{"/ip4/127.0.0.1/tcp/0"}, DHTMode: ip.DHTClient, DisableHolePunching: true,
		Gater: nettest.RelayOnly{}, Resolver: nettest.Resolver(),
		RotationInterval: -1, RotationGrace: time.Second, ReservationTimeout: time.Second, DHTBootstrapTimeout: time.Second,
		AckTimeout: 300 * time.Millisecond, MaxRetryDelay: 2 * time.Second, AckDelay: 20 * time.Millisecond,
		HeartbeatInterval: time.Second, HeartbeatJitter: 100 * time.Millisecond, BuddyTimeout: 4 * time.Second,
		PresenceGrace: 2 * time.Second, PresenceRetry: 200 * time.Millisecond, SignOffTimeout: time.Second,
		PublishRetry: time.Second, PublishPutInterval: -1,
		LookupMin: time.Second, LookupMax: 2 * time.Second, LookupTimeout: time.Second,
		RedeliverInterval: time.Second,
		Sessions:          ip.SessionOptions{SendTimeout: time.Second, OpenTimeout: time.Second},
	}
	if fr != nil {
		o.Radio = &RadioOptions{
			Spec: "fake",
			Open: func(ctx context.Context, cfg mesh.RadioConfig) (*mesh.Radio, error) {
				return mesh.StartRadio(ctx, fr.Start(), cfg)
			},
			ReconnectMin: 20 * time.Millisecond, ReconnectMax: 200 * time.Millisecond,
			MeshTiming: router.MeshTiming{FrameAirtime: 20 * time.Millisecond, Slack: 300 * time.Millisecond},
		}
	}
	return o
}

// newRadioDaemon starts a daemon with radio fr (none if nil) on wire w.
func newRadioDaemon(t *testing.T, w *wire, name string, fr *meshtest.FakeRadio, tweak ...func(*NetworkOptions)) *netDaemon {
	t.Helper()
	dir := tempDir(t)
	if _, err := Init(ctx, initCfg(dir)); err != nil {
		t.Fatal(err)
	}
	d := &netDaemon{t: t, name: name, dir: dir, opts: radioNetwork(fr)}
	for _, f := range tweak {
		f(d.opts)
	}
	d.start()
	t.Cleanup(d.stop)
	d.SetFrameSink(wireSink{w: w, from: d.Identity()})
	w.mu.Lock()
	w.nodes[d.Identity()] = d.Node
	w.mu.Unlock()
	return d
}

func waitRadio(t *testing.T, d *netDaemon, connects int) *RadioStatus {
	t.Helper()
	var st *RadioStatus
	waitUntil(t, d.name+"'s radio connected", func() bool {
		st = d.Radio()
		return st != nil && st.Connected && st.Connects >= connects
	})
	return st
}

// sendBeaconNow has d's beacon scheduler send a beacon now, through the
// sink the radio attached.
func sendBeaconNow(t *testing.T, d *netDaemon) {
	t.Helper()
	d.bcn.mu.Lock()
	sink := d.bcn.sink
	d.bcn.mu.Unlock()
	if sink == nil {
		t.Fatalf("%s: no beacon sink", d.name)
	}
	if _, sent := d.bcn.send(ctx, sink, d.now(), true, false); !sent {
		t.Fatalf("%s: beacon not sent", d.name)
	}
}

// hear has from's radio send a frame that isn't OpenAIM's, so to's radio
// has heard node (its NodeDB), as it would any traffic from it.
func hear(t *testing.T, from, to *netDaemon, node uint32) {
	t.Helper()
	if err := from.net.radio.current().Broadcast(ctx, []byte{0x21, 1, 2, 3, 4, 5, 6, 7, 8, 9}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, to.name+" heard "+from.name, func() bool {
		r := to.net.radio.current()
		if r == nil {
			return false
		}
		ns, ok := r.Node(node)
		return ok && !ns.LastHeard.IsZero()
	})
}

func buddyID(t *testing.T, of *netDaemon, k *netDaemon) int64 {
	t.Helper()
	return mustBuddy(t, of.Node, k.Identity()).ID
}

// radioPair is alice and bob with radios, buddies, each with the other's
// node from their REACH, and each radio having heard the other's (by their
// beacons).
func radioPair(t *testing.T) (m *meshtest.FakeMesh, fa, fb *meshtest.FakeRadio, a, b *netDaemon) {
	t.Helper()
	m = meshtest.NewMesh(meshtest.MeshOptions{Seed: 1})
	t.Cleanup(m.Close)
	fa, fb = m.NewRadio(nodeA), m.NewRadio(nodeB)
	w := newWire(t)
	a, b = newRadioDaemon(t, w, "alice", fa), newRadioDaemon(t, w, "bob", fb)
	waitRadio(t, a, 1)
	waitRadio(t, b, 1)
	// The radios hear each other, as they would a buddy request sent over
	// the air (this one goes on the wire).
	hear(t, a, b, nodeA)
	hear(t, b, a, nodeB)
	// Bob asks; alice's accept goes through her router: IP fails, and it
	// goes as a DM to the node bob's request named.
	if _, err := b.AddBuddy(ctx, a.Identity().String(), "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := a.AcceptBuddy(ctx, b.Identity().String()); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "bob has alice's accept", func() bool {
		ba, err := b.store.BuddyByKey(ctx, a.Identity())
		return err == nil && ba.State == store.Accepted
	})
	waitUntil(t, "each knows the other's node", func() bool {
		return a.net.rch.MeshRoute(buddyID(t, a, b), time.Now()).Node == nodeB &&
			b.net.rch.MeshRoute(buddyID(t, b, a), time.Now()).Node == nodeA
	})
	sendBeaconNow(t, a)
	sendBeaconNow(t, b)
	waitUntil(t, "each radio heard the other", func() bool {
		return a.net.rch.MeshRoute(buddyID(t, a, b), time.Now()).State == router.MeshHeard &&
			b.net.rch.MeshRoute(buddyID(t, b, a), time.Now()).State == router.MeshHeard
	})
	return m, fa, fb, a, b
}

// received counts the IMs from with text in to's history.
func received(t *testing.T, to, from *netDaemon, text string) int {
	t.Helper()
	h, err := to.History(ctx, from.Identity().String(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, m := range h {
		if m.Direction == Incoming && m.Text == text {
			n++
		}
	}
	return n
}

// dataPackets are the OpenAIM packets a radio's client sent, to dst.
func dataPackets(fr *meshtest.FakeRadio, dst uint32) int {
	n := 0
	for _, p := range fr.Sent() {
		if p.GetTo() == dst && p.GetDecoded().GetPortnum() == mesh.DefaultPortNum {
			n++
		}
	}
	return n
}

// An IM to a buddy whose node is known (from their authenticated REACH)
// and was heard goes as a mesh DM, arrives once, and is delivered on the
// firmware's ack with route "mesh".
func TestRadioIMOverMeshDM(t *testing.T) {
	_, fa, _, a, b := radioPair(t)
	if r := a.net.reachBody(); r.GetMesh().GetNodeNum() != nodeA {
		t.Fatalf("our REACH %v", r)
	}
	if own := a.net.pres.Own(); own.MeshNode != nodeA {
		t.Fatalf("our presence names node %x", own.MeshNode)
	}
	dms := dataPackets(fa, nodeB)
	acks := a.Metrics().Value("openaim_acks_total", "route", "mesh")
	ia := a.mark()
	msg, err := a.SendIM(ctx, b.Identity().String(), "over the air")
	if err != nil || msg.IPOnly {
		t.Fatalf("send %+v %v", msg, err)
	}
	a.waitEvent(ia, "delivered", func(e Event) bool {
		return e.Kind == EventMessageUpdated && e.Update.MsgID == msg.MsgID && e.Update.State == DeliveryAcked
	})
	if got := dataPackets(fa, nodeB); got <= dms {
		t.Fatalf("no DM to bob's node (%d before, %d after)", dms, got)
	}
	waitUntil(t, "bob has it", func() bool { return received(t, b, a, "over the air") == 1 })
	h, err := a.History(ctx, b.Identity().String(), 1)
	if err != nil || len(h) != 1 || h[0].Route != store.RouteMesh || h[0].State != store.Acked {
		t.Fatalf("history %+v %v", h, err)
	}
	time.Sleep(300 * time.Millisecond) // a duplicate would have come by now
	if n := received(t, b, a, "over the air"); n != 1 {
		t.Fatalf("bob has it %d times", n)
	}
	st := a.Radio()
	if st.FramesOut == 0 || b.Radio().FramesIn == 0 || st.Airtime == nil || st.Airtime.Counts[0].Sent == 0 {
		t.Fatalf("radio status %+v", st)
	}
	if v := a.Metrics().Value("openaim_acks_total", "route", "mesh"); v != acks+1 {
		t.Fatalf("mesh acks %v, %v before", v, acks)
	}
}

// With the buddy's node unknown the IM goes by broadcast, and is delivered
// by bob's broadcast ACK. A frame from bob's radio that doesn't
// authenticate teaches nothing: the Meshtastic sender is not a reach hint.
func TestRadioBroadcastWhenNodeUnknown(t *testing.T) {
	_, fa, _, a, b := radioPair(t)
	bid := buddyID(t, a, b)
	a.net.rch.Forget(bid)
	if d := a.net.rch.MeshRoute(bid, time.Now()); d.State != router.MeshUnknown {
		t.Fatalf("after forget: %+v", d)
	}
	// Bob's radio sends junk on the channel; alice's hears it from nodeB.
	in := a.Radio().FramesIn
	hear(t, b, a, nodeB)
	waitUntil(t, "alice took it", func() bool { return a.Radio().FramesIn > in })
	if d := a.net.rch.MeshRoute(bid, time.Now()); d.State != router.MeshUnknown {
		t.Fatalf("a frame's sender became a hint: %+v", d)
	}

	bcasts, dms := dataPackets(fa, 0xFFFFFFFF), dataPackets(fa, nodeB)
	ia := a.mark()
	msg, err := a.SendIM(ctx, b.Identity().String(), "anyone there?")
	if err != nil {
		t.Fatal(err)
	}
	a.waitEvent(ia, "delivered", func(e Event) bool {
		return e.Kind == EventMessageUpdated && e.Update.MsgID == msg.MsgID && e.Update.State == DeliveryAcked
	})
	if dataPackets(fa, 0xFFFFFFFF) <= bcasts {
		t.Fatal("no broadcast")
	}
	if dataPackets(fa, nodeB) != dms {
		t.Fatal("a DM to bob's node")
	}
	if n := received(t, b, a, "anyone there?"); n != 1 {
		t.Fatalf("bob has it %d times", n)
	}
	if h, _ := a.History(ctx, b.Identity().String(), 1); len(h) != 1 || h[0].Route != store.RouteMesh {
		t.Fatalf("history %+v", h)
	}
	if b.net.rt.Stats().AcksSent == 0 {
		t.Fatal("bob sent no ACK")
	}
}

// An IM too long for the mesh layout is IP-only: with only the mesh to bob
// it waits, and clients are told why.
func TestRadioIPOnlyWaits(t *testing.T) {
	_, _, _, a, b := radioPair(t)
	text := strings.Repeat("long ", 200)
	ia := a.mark()
	msg, err := a.SendIM(ctx, b.Identity().String(), text)
	if err != nil || !msg.IPOnly {
		t.Fatalf("send %+v %v", msg, err)
	}
	a.waitEvent(ia, "waiting for IP", func(e Event) bool {
		return e.Kind == EventMessageUpdated && e.Update.MsgID == msg.MsgID && e.Update.Waiting == WaitingIPOnly
	})
	time.Sleep(200 * time.Millisecond)
	if n := received(t, b, a, text); n != 0 {
		t.Fatal("an IP-only IM went by radio")
	}
	if h, _ := a.History(ctx, b.Identity().String(), 1); len(h) != 1 || !h[0].IPOnly || h[0].State != store.Queued {
		t.Fatalf("history %+v", h)
	}
}

// A beacon sent by alice over the mesh reaches bob: alice shows present,
// and bob learns her node from it.
func TestRadioBeacon(t *testing.T) {
	_, _, _, a, b := radioPair(t)
	aid := buddyID(t, b, a)
	b.net.rch.Forget(aid)
	accepted := b.Metrics().Value("openaim_beacons_received_total", "result", "accepted")
	sendBeaconNow(t, a)
	waitUntil(t, "bob accepted the beacon", func() bool {
		return b.Metrics().Value("openaim_beacons_received_total", "result", "accepted") > accepted
	})
	waitUntil(t, "bob learned alice's node", func() bool { return b.net.rch.MeshRoute(aid, time.Now()).Node == nodeA })
	if p := b.BuddyPresence(a.Identity()); p.State != Online {
		t.Fatalf("alice at bob: %+v", p)
	}
	if a.Metrics().Value("openaim_beacons_sent_total", "result", "ok") == 0 {
		t.Fatal("no beacon counted as sent")
	}
}

// A message held because the buddy's node, known from their authenticated
// REACH, hasn't been heard goes by mesh DM as soon as the radio hears the
// node (radioState.nodeHeard), not at the router's next IP retry.
func TestRadioHeardNodeWakesRouter(t *testing.T) {
	m := meshtest.NewMesh(meshtest.MeshOptions{Seed: 3})
	t.Cleanup(m.Close)
	fa, fb := m.NewRadio(nodeA), m.NewRadio(nodeB)
	w := newWire(t)
	// Alice's router tries IP again only a minute after it failed, and bob
	// doesn't resend his request (alice would answer it with her accept
	// again, which flushes her router): before then, only the radio
	// hearing bob's node can get her accept out.
	a := newRadioDaemon(t, w, "alice", fa, func(o *NetworkOptions) { o.AckTimeout, o.MaxRetryDelay = time.Minute, time.Minute })
	b := newRadioDaemon(t, w, "bob", fb, func(o *NetworkOptions) { o.RedeliverInterval = time.Hour })
	waitRadio(t, a, 1)
	waitRadio(t, b, 1)
	hear(t, a, b, nodeA) // bob's radio has heard alice's; not the other way

	// Bob asks (on the wire); alice accepts. Her accept goes through her
	// router: IP fails, and bob's node, from his request's REACH, hasn't
	// been heard, so it waits.
	if _, err := b.AddBuddy(ctx, a.Identity().String(), "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := a.AcceptBuddy(ctx, b.Identity().String()); err != nil {
		t.Fatal(err)
	}
	bid := buddyID(t, a, b)
	if d := a.net.rch.MeshRoute(bid, time.Now()); d.State != router.MeshNotHeard || d.Node != nodeB {
		t.Fatalf("bob's node at alice: %+v", d)
	}
	time.Sleep(time.Second) // the router at work, if it would send
	if n := dataPackets(fa, nodeB); n != 0 {
		t.Fatalf("%d DMs to a node not heard", n)
	}
	if ba, err := b.store.BuddyByKey(ctx, a.Identity()); err != nil || ba.State == store.Accepted {
		t.Fatalf("bob has alice as %+v (%v) before her accept could go", ba, err)
	}

	// Alice's radio hears bob's: the accept goes by DM at once (waitUntil
	// gives up long before her router would try again).
	hear(t, b, a, nodeB)
	waitUntil(t, "bob has alice's accept", func() bool {
		ba, err := b.store.BuddyByKey(ctx, a.Identity())
		return err == nil && ba.State == store.Accepted
	})
	// The DM's firmware ack may reach alice's router after bob has it.
	waitUntil(t, "alice's DM done", func() bool { return a.net.rt.Stats().MeshDMSends > 0 })
	if dataPackets(fa, nodeB) == 0 || a.net.rt.Stats().MeshBroadcasts != 0 {
		t.Fatal("the accept went, but not by mesh DM")
	}
}

// The radio reboots, and later drops off: the daemon reconnects each time,
// tells the router, and IMs still go.
func TestRadioReconnects(t *testing.T) {
	_, fa, _, a, b := radioPair(t)
	fa.Reboot()
	waitRadio(t, a, 2)
	fa.Drop()
	st := waitRadio(t, a, 3)
	if st.Node != nodeA || !st.Channel || st.ChannelCreated {
		t.Fatalf("status after reconnecting %+v", st)
	}
	if v := a.Metrics().Value("openaim_radio_connects_total"); v != 3 {
		t.Fatalf("connects %v", v)
	}
	if v := a.Metrics().Value("openaim_radio_connected"); v != 1 {
		t.Fatalf("connected %v", v)
	}
	ia := a.mark()
	msg, err := a.SendIM(ctx, b.Identity().String(), "still here")
	if err != nil {
		t.Fatal(err)
	}
	a.waitEvent(ia, "delivered", func(e Event) bool {
		return e.Kind == EventMessageUpdated && e.Update.MsgID == msg.MsgID && e.Update.State == DeliveryAcked
	})
	if n := received(t, b, a, "still here"); n != 1 {
		t.Fatalf("bob has it %d times", n)
	}
}

// Status shows the radio and what's wrong with its setup; a daemon without
// a radio has none, and advertises no node.
func TestRadioStatus(t *testing.T) {
	m := meshtest.NewMesh(meshtest.MeshOptions{Seed: 2})
	t.Cleanup(m.Close)
	fa := m.NewRadio(nodeA)
	fa.LongName = "Alice's radio" // names her
	fa.MQTT = &meshpb.ModuleConfig_MQTTConfig{Enabled: true}
	w := newWire(t)
	a := newRadioDaemon(t, w, "alice", fa)
	st := waitRadio(t, a, 1)
	if st.Spec != "fake" || st.Node != nodeA || st.Region != "US" || st.ModemPreset != "LONG_FAST" || !st.Channel ||
		!st.ChannelCreated || st.Airtime == nil {
		t.Fatalf("status %+v", st)
	}
	codes := make([]mesh.WarningCode, 0, len(st.Warnings))
	for _, w := range st.Warnings {
		codes = append(codes, w.Code)
	}
	if !slices.Contains(codes, mesh.WarnNodeNameIdentity) {
		t.Fatalf("warnings %v", st.Warnings)
	}
	if ch := fa.Channel(int32(st.ChannelIndex)); ch.GetSettings().GetName() != mesh.DefaultChannelName ||
		string(ch.GetSettings().GetPsk()) != string(DefaultChannelPSK()) {
		t.Fatalf("channel %v", ch)
	}

	c := newRadioDaemon(t, w, "carol", nil)
	if c.Radio() != nil {
		t.Fatal("a radio without --radio")
	}
	if r := c.net.reachBody(); r.GetMesh() != nil {
		t.Fatalf("REACH without a radio %v", r)
	}
}

func TestChannelPSK(t *testing.T) {
	if k := DefaultChannelPSK(); len(k) != 32 || k[0] == 0 {
		t.Fatalf("%x", k)
	}
	for n, ok := range map[int]bool{0: false, 1: false, 16: true, 32: true, 33: false} {
		if err := CheckChannelPSK(make([]byte, n)); (err == nil) != ok {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
}
