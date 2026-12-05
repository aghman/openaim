package daemon

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aghman/openaim/internal/presence"
	"github.com/aghman/openaim/internal/store"
	"github.com/aghman/openaim/internal/transport/mesh"
	"github.com/aghman/openaim/internal/transport/mesh/meshtest"
)

// Radio-only daemons (NetworkOptions.NoIP, openaimd run --no-ip): no IP
// transport, the radio alone (docs/mesh.md).

func radioOnly(o *NetworkOptions) { o.NoIP = true }

// checkNoIP checks that d runs radio-only: nothing of the IP transport, no
// IP in status, our REACH or the metrics, and metrics that still export.
func checkNoIP(t *testing.T, d *netDaemon) {
	t.Helper()
	s := d.net
	if s.ip() || s.node != nil || s.dht != nil || s.sess != nil || s.pub != nil || s.rly != nil {
		t.Fatalf("%s: IP parts running", d.name)
	}
	if d.Network() != nil {
		t.Fatalf("%s: IP network status %+v", d.name, d.Network())
	}
	if r := d.ourReach(); r != nil && len(r.GetIp()) != 0 {
		t.Fatalf("%s: our REACH has IP hints: %v", d.name, r)
	}
	if h := d.contactHint(); h != "" {
		t.Fatalf("%s: contact hint %q", d.name, h)
	}
	if err := d.Rotate(ctx); !errors.Is(err, ErrNoIP) || !errors.Is(err, ErrOffline) {
		t.Fatalf("%s: rotate: %v", d.name, err)
	}
	m := d.Metrics()
	for _, name := range []string{"openaim_ip_sessions_up", "openaim_ip_generation", "openaim_ip_frames_in_total",
		"openaim_dht_routing_table_peers", "openaim_relay_reservations_active"} {
		if m.Family(name) != nil {
			t.Fatalf("%s: IP metric %s", d.name, name)
		}
	}
	for _, name := range []string{"openaim_router_sends_total", "openaim_presence_received_total", "openaim_buddies_online",
		"openaim_radio_connected", "openaim_acks_total"} {
		if m.Family(name) == nil {
			t.Fatalf("%s: no metric %s", d.name, name)
		}
	}
	if err := m.WritePrometheus(io.Discard); err != nil {
		t.Fatal(err)
	}
}

// Alice runs radio-only and bob with IP and a radio, on one FakeMesh. Once
// buddies they chat over the mesh both ways, see each other's presence by
// beacons, and each sees the other go offline on their sign-off beacon.
func TestRadioOnly(t *testing.T) {
	m := meshtest.NewMesh(meshtest.MeshOptions{Seed: 4})
	t.Cleanup(m.Close)
	fa, fb := m.NewRadio(nodeA), m.NewRadio(nodeB)
	w := newWire(t)
	a := newRadioDaemon(t, w, "alice", fa, radioOnly)
	b := newRadioDaemon(t, w, "bob", fb)
	waitRadio(t, a, 1)
	waitRadio(t, b, 1)
	checkNoIP(t, a)
	if b.Network() == nil {
		t.Fatal("bob has no IP network")
	}
	if r := a.ourReach(); r.GetMesh().GetNodeNum() != nodeA {
		t.Fatalf("alice's REACH %v", r)
	}
	hear(t, a, b, nodeA)
	hear(t, b, a, nodeB)

	// Buddies: bob's request travels the in-memory wire (requests by
	// radio: TestRadioOnlyBuddyRequestOverMesh); alice's accept and bob's
	// answering accept go through the routers, by mesh DM to the node each
	// one's REACH named.
	if _, err := b.AddBuddy(ctx, a.Identity().String(), "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := a.AcceptBuddy(ctx, b.Identity().String()); err != nil {
		t.Fatal(err)
	}
	aid, bid := buddyID(t, b, a), buddyID(t, a, b)
	waitUntil(t, "each has the other's beacon key", func() bool {
		pa, errA := a.store.Peer(ctx, bid)
		pb, errB := b.store.Peer(ctx, aid)
		return errA == nil && errB == nil && pa.BeaconKey != nil && pb.BeaconKey != nil
	})
	if ba := mustBuddy(t, b.Node, a.Identity()); ba.State != store.Accepted {
		t.Fatalf("alice at bob: %s", ba.State)
	}
	if _, ok := a.net.rch.IPRoute(bid, time.Now()); ok {
		t.Fatal("alice has an IP route")
	}
	if d := a.net.rch.MeshRoute(bid, time.Now()); d.Node != nodeB {
		t.Fatalf("bob's node at alice: %+v", d)
	}
	waitUntil(t, "bob knows alice's node", func() bool { return b.net.rch.MeshRoute(aid, time.Now()).Node == nodeA })

	// Presence by beacons, both ways.
	ia, ib := a.mark(), b.mark()
	sendBeaconNow(t, a)
	sendBeaconNow(t, b)
	a.waitEvent(ia, "bob online", presenceOf(b.Identity(), Online))
	b.waitEvent(ib, "alice online", presenceOf(a.Identity(), Online))
	if p := a.BuddyPresence(b.Identity()); p.State != Online || p.Connected {
		t.Fatalf("bob at alice: %+v", p)
	}

	// Chat both ways over the mesh.
	chat := func(from, to *netDaemon, text string) {
		t.Helper()
		i := from.mark()
		msg, err := from.SendIM(ctx, to.Identity().String(), text)
		if err != nil || msg.IPOnly {
			t.Fatalf("%s sends %+v %v", from.name, msg, err)
		}
		from.waitEvent(i, from.name+"'s IM delivered", updateOf(msg, DeliveryAcked))
		waitUntil(t, to.name+" has it", func() bool { return received(t, to, from, text) == 1 })
		h, err := from.History(ctx, to.Identity().String(), 1)
		if err != nil || len(h) != 1 || h[0].Route != store.RouteMesh {
			t.Fatalf("%s's history %+v %v", from.name, h, err)
		}
	}
	chat(a, b, "no internet up here")
	chat(b, a, "got it, over the air")
	chat(a, b, "again")
	time.Sleep(300 * time.Millisecond) // a duplicate would have come by now
	if n := received(t, b, a, "no internet up here"); n != 1 {
		t.Fatalf("bob has it %d times", n)
	}
	if st := a.net.rt.Stats(); st.AcksSent != st.MeshAcksSent || st.MeshDMSends == 0 {
		t.Fatalf("alice's router stats %+v", st)
	}
	// Bob's mesh traffic keeps him present at alice's past his heartbeat
	// timeout (BuddyTimeout, 4 s): there are no sessions and no heartbeats.
	time.Sleep(b.opts.BuddyTimeout + time.Second)
	if p := a.BuddyPresence(b.Identity()); p.State != Online {
		t.Fatalf("bob at alice after the heartbeat timeout: %+v", p)
	}

	// An IM too long for the mesh waits as IP-only.
	long := strings.Repeat("long ", 200)
	i := a.mark()
	msg, err := a.SendIM(ctx, b.Identity().String(), long)
	if err != nil || !msg.IPOnly {
		t.Fatalf("send %+v %v", msg, err)
	}
	a.waitEvent(i, "waiting for IP", func(e Event) bool {
		return e.Kind == EventMessageUpdated && e.Update.MsgID == msg.MsgID && e.Update.Waiting == WaitingIPOnly
	})
	checkNoIP(t, a)

	// Alice signs off: her OFFLINE beacon takes her offline at bob's.
	akey, bkey := a.Identity(), b.Identity()
	ib = b.mark()
	a.stop()
	b.waitEvent(ib, "alice signed off", func(e Event) bool {
		return presenceOf(akey, Offline)(e) && e.BuddyPresence.Reason == string(presence.ReasonSignedOff)
	})
	// She comes back (a second later: beacon timestamps are in seconds, and
	// bob keeps her newest), and her startup beacon brings her back online.
	time.Sleep(1100 * time.Millisecond)
	ib = b.mark()
	a.start()
	waitRadio(t, a, 1)
	checkNoIP(t, a)
	b.waitEvent(ib, "alice back", presenceOf(akey, Online))

	// Bob signs off: his OFFLINE beacon takes him offline at alice's.
	ia = a.mark()
	sendBeaconNow(t, b)
	a.waitEvent(ia, "bob online again", presenceOf(bkey, Online))
	b.stop()
	a.waitEvent(ia, "bob signed off", func(e Event) bool {
		return presenceOf(bkey, Offline)(e) && e.BuddyPresence.Reason == string(presence.ReasonSignedOff)
	})
}

// A radio-only daemon starts with its radio not there: it keeps trying,
// shows the radio down and no REACH (one would say "no radio"), stops
// cleanly while trying, and connects once the radio appears.
func TestRadioOnlyNoRadioYet(t *testing.T) {
	m := meshtest.NewMesh(meshtest.MeshOptions{Seed: 5})
	t.Cleanup(m.Close)
	fa := m.NewRadio(nodeA)
	var there atomic.Bool
	var tries atomic.Int64
	open := func(o *NetworkOptions) {
		o.NoIP = true
		o.Radio.Open = func(ctx context.Context, cfg mesh.RadioConfig) (*mesh.Radio, error) {
			tries.Add(1)
			if !there.Load() {
				return nil, errors.New("no such device")
			}
			return mesh.StartRadio(ctx, fa.Start(), cfg)
		}
	}
	w := newWire(t)
	a := newRadioDaemon(t, w, "alice", fa, open)
	waitUntil(t, "a few tries", func() bool { return tries.Load() >= 3 })
	st := a.Radio()
	if st == nil || st.Connected || st.Connects != 0 || st.Node != 0 || !strings.Contains(st.LastError, "no such device") {
		t.Fatalf("radio status %+v", st)
	}
	checkNoIP(t, a)
	if r := a.ourReach(); r != nil {
		t.Fatalf("a REACH before the radio connected: %v", r)
	}
	if v := a.Metrics().Value("openaim_radio_connected"); v != 0 {
		t.Fatalf("connected %v", v)
	}
	if _, err := a.Status(ctx); err != nil {
		t.Fatal(err)
	}

	// It stops while still trying, promptly.
	start := time.Now()
	a.stop()
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("stopping took %v", d)
	}

	// Started again, it connects once the radio is there.
	a.start()
	there.Store(true)
	st = waitRadio(t, a, 1)
	if st.Node != nodeA {
		t.Fatalf("radio status %+v", st)
	}
	if r := a.ourReach(); r.GetMesh().GetNodeNum() != nodeA || len(r.GetIp()) != 0 {
		t.Fatalf("our REACH %v", r)
	}
	checkNoIP(t, a)
}

// The radio goes away under a radio-only daemon: it shows the radio down,
// keeps its node for REACH, keeps trying, and stops cleanly.
func TestRadioOnlyRadioGone(t *testing.T) {
	m := meshtest.NewMesh(meshtest.MeshOptions{Seed: 6})
	t.Cleanup(m.Close)
	fa := m.NewRadio(nodeA)
	var gone atomic.Bool
	var tries atomic.Int64
	open := func(o *NetworkOptions) {
		o.NoIP = true
		o.Radio.Open = func(ctx context.Context, cfg mesh.RadioConfig) (*mesh.Radio, error) {
			tries.Add(1)
			if gone.Load() {
				return nil, errors.New("device unplugged")
			}
			return mesh.StartRadio(ctx, fa.Start(), cfg)
		}
	}
	w := newWire(t)
	a := newRadioDaemon(t, w, "alice", fa, open)
	waitRadio(t, a, 1)
	gone.Store(true)
	n := tries.Load()
	fa.Drop()
	waitUntil(t, "the radio down and retried", func() bool {
		st := a.Radio()
		return !st.Connected && tries.Load() >= n+2
	})
	st := a.Radio()
	if st.Node != nodeA || st.Connects != 1 || !strings.Contains(st.LastError, "unplugged") {
		t.Fatalf("radio status %+v", st)
	}
	if v := a.Metrics().Value("openaim_radio_connected"); v != 0 {
		t.Fatalf("connected %v", v)
	}
	if r := a.ourReach(); r.GetMesh().GetNodeNum() != nodeA {
		t.Fatalf("our REACH while the radio is away %v", r)
	}
	checkNoIP(t, a)
	start := time.Now()
	a.stop()
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("stopping took %v", d)
	}
}

// Radio-only needs a radio.
func TestRadioOnlyNeedsRadio(t *testing.T) {
	dir := tempDir(t)
	if _, err := Init(ctx, initCfg(dir)); err != nil {
		t.Fatal(err)
	}
	_, err := Open(ctx, Config{DataDir: dir, Passphrase: testPass, KeystoreParams: fast, DisableHandleLoop: true,
		Network: &NetworkOptions{NoIP: true}})
	if err == nil || !strings.Contains(err.Error(), "radio") {
		t.Fatalf("open: %v", err)
	}
}
