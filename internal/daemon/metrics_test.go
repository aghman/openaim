package daemon

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"

	"github.com/aghman/openaim/internal/daemon/nettest"
	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/identity"
	"github.com/aghman/openaim/internal/metrics"
	"github.com/aghman/openaim/internal/rendezvous"
	"github.com/aghman/openaim/internal/router"
)

// TestInboundFrameMetrics: each outcome of the inbound path moves its
// counter, labelled by frame kind and transport, and nothing that names a
// key or a peer ends up in the metrics.
func TestInboundFrameMetrics(t *testing.T) {
	dir := tempDir(t)
	me, err := Init(ctx, initCfg(dir))
	if err != nil {
		t.Fatal(err)
	}
	n := open(t, dir)
	bob, carol, dave := peer(t, 2), peer(t, 3), peer(t, 4)
	if _, err := n.AddBuddy(ctx, bob.Public().String(), "Bob", ""); err != nil {
		t.Fatal(err)
	}
	p, _ := bob.Pair(me.Public())
	k := frame.NewConvKey(p.Send)
	seq := uint64(0)
	seal := func(at time.Time, l frame.Layout, text string) []byte {
		seq++
		in := frame.Inner{Type: frame.IM, Time: frame.Timestamp(at), Seq: seq, Body: []byte(text)}
		s, err := frame.Seal(k, k.Tag(frame.Day(time.Now())), l, in.Marshal()) // today's tag; at is the inner time
		if err != nil {
			t.Fatal(err)
		}
		return s.Frames[0]
	}
	now := time.Now()

	f := seal(now, frame.LayoutMesh, "hello")
	if res, err := n.HandleFrame(ctx, f); err != nil || res.Status != frame.Delivered {
		t.Fatalf("first: %v %v", res.Status, err)
	}
	if res, err := n.HandleFrame(ctx, f); err != nil || res.Status != frame.Duplicate {
		t.Fatalf("replay: %v %v", res.Status, err)
	}
	if res, err := n.HandleFrameFrom(ctx, "ip", seal(now, frame.LayoutIP, "over ip")); err != nil || res.Status != frame.Delivered {
		t.Fatalf("ip: %v %v", res.Status, err)
	}
	bad := slices.Clone(seal(now, frame.LayoutIP, "tampered"))
	bad[len(bad)-1] ^= 1
	if _, err := n.HandleFrameFrom(ctx, "ip", bad); !errors.Is(err, frame.ErrAuth) {
		t.Fatalf("tampered: %v", err)
	}
	if _, err := n.HandleFrameFrom(ctx, "ip", seal(now.Add(-30*24*time.Hour), frame.LayoutIP, "old")); !errors.Is(err, frame.ErrStale) {
		t.Fatalf("stale: %v", err)
	}
	if _, err := n.HandleFrameFrom(ctx, "mesh", sealFromID(t, carol, me.Public())); !errors.Is(err, frame.ErrUnknownTag) {
		t.Fatalf("stranger: %v", err)
	}
	if _, err := n.HandleFrameFrom(ctx, "carrier-pigeon", []byte{0xff, 1, 2}); err == nil {
		t.Fatal("garbage accepted")
	}
	if _, err := n.HandleFrame(ctx, nil); err == nil {
		t.Fatal("empty frame accepted")
	}
	// A first contact for someone else fails its AEAD here.
	in := frame.Inner{Type: frame.BuddyRequest, Time: frame.Timestamp(now), Body: nil}
	fc, err := frame.SealFirstContact(carol, dave.Public(), frame.LayoutIP, in.Marshal(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.HandleFrameFrom(ctx, "ip", fc.Frames[0]); !errors.Is(err, frame.ErrAuth) {
		t.Fatalf("first contact for dave: %v", err)
	}

	m := n.Metrics()
	for _, c := range []struct {
		name, kind, transport string
		want                  float64
	}{
		{"openaim_frames_received_total", "data", "local", 2},
		{"openaim_frames_received_total", "data_ip", "ip", 3},
		{"openaim_frames_received_total", "data", "mesh", 1},
		{"openaim_frames_received_total", "first_contact_ip", "ip", 1},
		{"openaim_frames_received_total", "other", "other", 1},
		{"openaim_frames_received_total", "other", "local", 1},
		{"openaim_messages_reassembled_total", "data", "local", 1},
		{"openaim_messages_reassembled_total", "data_ip", "ip", 1},
		{"openaim_frames_dedup_hits_total", "data", "local", 1},
		{"openaim_frames_aead_failures_total", "data_ip", "ip", 1},
		{"openaim_frames_aead_failures_total", "first_contact_ip", "ip", 1},
		{"openaim_frames_replay_rejects_total", "data_ip", "ip", 1},
		{"openaim_frames_unknown_tag_total", "data", "mesh", 1},
		{"openaim_frames_malformed_total", "other", "other", 1},
		{"openaim_frames_malformed_total", "other", "local", 1},
	} {
		if got := m.Value(c.name, "kind", c.kind, "transport", c.transport); got != c.want {
			t.Errorf("%s{kind=%s,transport=%s} = %v, want %v", c.name, c.kind, c.transport, got, c.want)
		}
	}
	if got := m.Value("openaim_frames_aead_failures_total"); got != 2 {
		t.Errorf("AEAD failures %v", got)
	}
	if got := m.Value("openaim_first_contact_frames_total"); got != 1 {
		t.Errorf("first contacts %v", got)
	}
	if got := m.Value("openaim_first_contact_dropped_total"); got != 1 {
		t.Errorf("first contacts dropped %v", got)
	}
	if m.Family("openaim_acks_total") != nil {
		t.Error("network metrics without a network")
	}
	if m.Value("openaim_uptime_seconds") < 0 {
		t.Error("negative uptime")
	}

	// No key or key ID anywhere in the exposition.
	var b strings.Builder
	if err := m.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	for _, id := range []interface{ String() string }{me.Public(), bob.Public(), carol.Public()} {
		if strings.Contains(b.String(), id.String()) {
			t.Fatalf("a key leaked into the metrics:\n%s", b.String())
		}
	}
	for _, kid := range []string{me.Public().KeyID(), bob.Public().KeyID()} {
		if strings.Contains(b.String(), kid) {
			t.Fatalf("a key ID leaked into the metrics:\n%s", b.String())
		}
	}
}

// TestRouterEventMetrics: the ACK latency is acked time minus the first
// send the event carries (from the store, so it survives restarts), the
// route label is the route the latest send took, falling back to the route
// now when the event doesn't know it, attempts are recorded per acked
// message, and failures count.
func TestRouterEventMetrics(t *testing.T) {
	r := metrics.New()
	m := newNetMetrics(r)
	t0 := time.Unix(1_700_000_000, 0)
	now := func(s string) func() string { return func() string { return s } }

	// Sent events record nothing: the first send is in the store.
	m.routerEvent(router.Event{OutboxID: 1, State: router.Sent, Attempts: 1, Route: "relay", FirstSent: t0}, t0, now("relay"))
	// Sent over the relay; the route now is direct: the label is relay.
	m.routerEvent(router.Event{OutboxID: 1, State: router.Acked, Attempts: 3, Route: "relay", FirstSent: t0},
		t0.Add(1500*time.Millisecond), now("direct"))
	m.routerEvent(router.Event{OutboxID: 2, State: router.Acked, Attempts: 1, Route: "direct", FirstSent: t0},
		t0.Add(250*time.Millisecond), now("none"))
	// Route unknown: the route now. First send unknown: no latency.
	m.routerEvent(router.Event{OutboxID: 3, State: router.Acked, Attempts: 1}, t0, now("direct"))
	m.routerEvent(router.Event{OutboxID: 4, State: router.Failed, Attempts: 9, Route: "relay"}, t0.Add(time.Hour), now("none"))
	m.routerEvent(router.Event{OutboxID: 5, State: router.Failed}, t0.Add(time.Hour), now("direct")) // never sent

	s := r.Snapshot()
	if s.Value("openaim_acks_total") != 3 || s.Value("openaim_acks_total", "route", "direct") != 2 ||
		s.Value("openaim_acks_total", "route", "relay") != 1 {
		t.Fatalf("acks %+v", s.Family("openaim_acks_total"))
	}
	lat := s.SummaryOf("openaim_ack_latency_seconds")
	if lat.Count != 2 || lat.Sum != 1.75 || lat.Min != 0.25 || lat.Max != 1.5 {
		t.Fatalf("latency %+v", lat)
	}
	if rl := s.SummaryOf("openaim_ack_latency_seconds", "route", "relay"); rl.Count != 1 || rl.Sum != 1.5 {
		t.Fatalf("relay latency %+v", rl)
	}
	att := s.SummaryOf("openaim_ack_attempts")
	if att.Count != 3 || att.Sum != 5 || att.Max != 3 || att.Buckets[0].Count != 2 {
		t.Fatalf("attempts %+v", att)
	}
	if s.Value("openaim_delivery_failures_total", "route", "relay") != 1 || s.Value("openaim_delivery_failures_total", "route", "none") != 1 {
		t.Fatalf("failures %+v", s.Family("openaim_delivery_failures_total"))
	}
}

// TestNetworkMetrics: two daemons that reach each other only through a
// relay that cuts circuits; the network's counters move as IMs are acked,
// circuits reset, keys rotate and rendezvous records are looked up.
func TestNetworkMetrics(t *testing.T) {
	r := nettest.StartRelay(t, &relay.RelayLimit{Duration: 3 * time.Second, Data: 1 << 20})
	a, b := newNetDaemon(t, "alice", r), newNetDaemon(t, "bob", r)
	befriend(t, a, b)

	ia := a.mark()
	m, err := a.SendIM(ctx, "bob", "metrics, please")
	if err != nil {
		t.Fatal(err)
	}
	a.waitEvent(ia, "IM acked", updateOf(m, DeliveryAcked))
	waitUntil(t, "the ACK counted", func() bool { return a.Metrics().Value("openaim_acks_total") >= 1 })
	sa, sb := a.Metrics(), b.Metrics()
	if got := sa.Value("openaim_acks_total", "route", "relay"); got < 1 {
		t.Errorf("acks over the relay: %+v", sa.Family("openaim_acks_total"))
	}
	if lat := sa.SummaryOf("openaim_ack_latency_seconds"); lat.Count < 1 || lat.Max <= 0 || lat.Max > 20 {
		t.Errorf("ack latency %+v", lat)
	}
	if att := sa.SummaryOf("openaim_ack_attempts"); att.Count < 1 || att.Min < 1 {
		t.Errorf("ack attempts %+v", att)
	}
	if got := sb.Value("openaim_messages_reassembled_total", "kind", "data_ip", "transport", "ip"); got < 1 {
		t.Errorf("b reassembled %v messages over ip", got)
	}
	// b asked a (befriend): a got b's first contact.
	if got := sa.Value("openaim_frames_received_total", "kind", "first_contact", "transport", "ip") +
		sa.Value("openaim_frames_received_total", "kind", "first_contact_ip", "transport", "ip"); got < 1 {
		t.Errorf("b's first contact: %v", got)
	}
	if sa.Value("openaim_first_contact_requests_total") != 1 {
		t.Errorf("a's requests: %v", sa.Value("openaim_first_contact_requests_total"))
	}
	for name, min := range map[string]float64{
		"openaim_router_sends_total":         1,
		"openaim_router_acks_sent_total":     0,
		"openaim_presence_sent_total":        1,
		"openaim_ip_frames_out_total":        1,
		"openaim_ip_sessions_up":             1,
		"openaim_ip_generation":              1,
		"openaim_dht_routing_table_peers":    1,
		"openaim_relay_reservations_active":  1,
		"openaim_buddies_online":             1,
		"openaim_ip_session_ups_total":       1,
		"openaim_relay_reservations_total":   1,
		"openaim_rendezvous_publishes_total": 1,
		"openaim_dht_puts_total":             1,
	} {
		if got := sa.Value(name); got < min {
			t.Errorf("%s = %v, want at least %v", name, got, min)
		}
	}
	if sa.Value("openaim_relay_reservations_total", "result", "ok") < 1 || sa.Value("openaim_dht_puts_total", "result", "ok") < 1 {
		t.Errorf("results: %+v %+v", sa.Family("openaim_relay_reservations_total"), sa.Family("openaim_dht_puts_total"))
	}
	for _, name := range []string{"openaim_ip_share_drops_total", "openaim_ip_global_evictions_total",
		"openaim_ip_inbound_streams", "openaim_ip_inbound_queued", "openaim_ip_remembered_peers"} {
		if sa.Family(name) == nil {
			t.Errorf("no %s", name)
		}
	}
	// The publisher saved the seq of a's record for b.
	p, err := a.pair(b.Identity())
	if err != nil {
		t.Fatal(err)
	}
	if seq, err := a.store.RendezvousSeq(ctx, rendezvous.Derive(p.Send, frame.Day(time.Now())).Key); err != nil || seq == 0 {
		t.Errorf("saved rendezvous seq %d, %v", seq, err)
	}

	// The relay cuts the circuit every 3 s.
	waitUntil(t, "a relay reset", func() bool { return a.Metrics().Value("openaim_ip_relay_resets_total") >= 1 })

	// A lookup goes to the DHT and finds b's record.
	if res, err := a.LookupBuddy(ctx, "bob"); err != nil || !res.Found || res.Err != nil || res.Record.ID != b.Network().PeerID {
		t.Fatalf("lookup: %+v, %v", res, err)
	}
	if sa := a.Metrics(); sa.Value("openaim_rendezvous_lookups_total", "result", "ok") < 1 || sa.Value("openaim_dht_gets_total", "result", "ok") < 1 {
		t.Errorf("lookups %+v gets %+v", sa.Family("openaim_rendezvous_lookups_total"), sa.Family("openaim_dht_gets_total"))
	}

	// A rotation counts, and moves the generation.
	if err := a.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	if sa := a.Metrics(); sa.Value("openaim_ip_rotations_total") != 1 || sa.Value("openaim_ip_generation") != 2 ||
		sa.Value("openaim_ip_rotation_failures_total") != 0 {
		t.Errorf("rotation: %v %v", sa.Value("openaim_ip_rotations_total"), sa.Value("openaim_ip_generation"))
	}

	// Peer IDs never become labels.
	var buf strings.Builder
	if err := a.Metrics().WritePrometheus(&buf); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{a.Network().PeerID.String(), b.Network().PeerID.String(), r.ID().String(), b.Identity().String()} {
		if strings.Contains(buf.String(), id) {
			t.Fatalf("%s leaked into the metrics", id)
		}
	}
}

// sealFromID seals an IM from identity from to to, in the mesh layout.
func sealFromID(t *testing.T, from *identity.Identity, to identity.PublicKey) []byte {
	t.Helper()
	p, err := from.Pair(to)
	if err != nil {
		t.Fatal(err)
	}
	k := frame.NewConvKey(p.Send)
	now := time.Now()
	in := frame.Inner{Type: frame.IM, Time: frame.Timestamp(now), Seq: 1, Body: []byte("who's this")}
	s, err := frame.Seal(k, k.Tag(frame.Day(now)), frame.LayoutMesh, in.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	return s.Frames[0]
}
