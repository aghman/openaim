package daemon

import (
	"bytes"
	"strings"
	"testing"
	"time"

	lpeer "github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/aghman/openaim/internal/body"
	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/invite"
	"github.com/aghman/openaim/internal/store"
	"github.com/aghman/openaim/internal/transport/mesh"
	"github.com/aghman/openaim/internal/transport/mesh/meshtest"
	pb "github.com/aghman/openaim/internal/wirepb"
)

// Buddy requests over the mesh (net_firstcontact.go, docs/mesh.md "Buddy
// requests"): daemons with radios on a FakeMesh and no IP route between
// them (every dial is refused, as in net_radio_test.go), whose requests go
// out through the network's own FrameSink rather than the in-memory wire.

// newMeshDaemon is newRadioDaemon without the wire: first contacts go
// through the network (IP, then the radio).
func newMeshDaemon(t *testing.T, name string, fr *meshtest.FakeRadio, tweak ...func(*NetworkOptions)) *netDaemon {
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
	waitRadio(t, d, 1)
	return d
}

// fcPackets are the FIRST_CONTACT packets fr's client sent to dst
// (mesh.BroadcastAddr for broadcasts), and whether any asked for an ack.
func fcPackets(fr *meshtest.FakeRadio, dst uint32) (n int, wantAck bool) {
	for _, p := range fr.Sent() {
		d := p.GetDecoded()
		if p.GetTo() != dst || d.GetPortnum() != mesh.DefaultPortNum || len(d.GetPayload()) == 0 ||
			d.GetPayload()[0] != frame.VerKind(frame.KindFirstContact) {
			continue
		}
		n++
		wantAck = wantAck || p.GetWantAck()
	}
	return n, wantAck
}

// answers are the OpenAIM packets fr's client sent other than beacons:
// what a recipient must not send before its user accepts.
func answers(fr *meshtest.FakeRadio) int {
	n := 0
	for _, p := range fr.Sent() {
		d := p.GetDecoded()
		if d.GetPortnum() == mesh.DefaultPortNum && len(d.GetPayload()) > 0 && d.GetPayload()[0] != frame.VerKind(frame.KindBeacon) {
			n++
		}
	}
	return n
}

func waitPendingIn(t *testing.T, at, from *netDaemon) store.Buddy {
	t.Helper()
	var b store.Buddy
	waitUntil(t, at.name+" has "+from.name+"'s request", func() bool {
		var err error
		b, err = at.store.BuddyByKey(ctx, from.Identity())
		return err == nil && b.State == store.PendingIn
	})
	return b
}

// imRoundTrip has each send the other an IM, delivered by radio.
func imRoundTrip(t *testing.T, a, b *netDaemon) {
	t.Helper()
	for _, p := range [][2]*netDaemon{{a, b}, {b, a}} {
		from, to := p[0], p[1]
		text := "hello from " + from.name
		mark := from.mark()
		msg, err := from.SendIM(ctx, to.Identity().String(), text)
		if err != nil || msg.IPOnly {
			t.Fatalf("%s sends: %+v %v", from.name, msg, err)
		}
		from.waitEvent(mark, from.name+"'s IM delivered", func(e Event) bool {
			return e.Kind == EventMessageUpdated && e.Update.MsgID == msg.MsgID && e.Update.State == DeliveryAcked
		})
		waitUntil(t, to.name+" has the IM", func() bool { return received(t, to, from, text) == 1 })
		if h, _ := from.History(ctx, to.Identity().String(), 1); len(h) != 1 || h[0].Route != store.RouteMesh {
			t.Fatalf("%s's history %+v", from.name, h)
		}
	}
}

// Two daemons with radios and no IP add each other by invite link and talk,
// entirely over the radio: the link names alice's node, bob's request goes
// to it as a DM without want_ack, alice's radio sends nothing until she
// accepts, and then the accepts and IMs go by mesh DM.
func TestRadioBuddyRequestOverMesh(t *testing.T) {
	m := meshtest.NewMesh(meshtest.MeshOptions{Seed: 11})
	t.Cleanup(m.Close)
	fa, fb := m.NewRadio(nodeA), m.NewRadio(nodeB)
	a, b := newMeshDaemon(t, "alice", fa), newMeshDaemon(t, "bob", fb)

	inv, err := a.CreateInvite(InviteOptions{})
	if err != nil || inv.Invite.Mesh != nodeA || !strings.HasSuffix(inv.Link, "m=a1a1a1a1") {
		t.Fatalf("invite %+v %v", inv, err)
	}
	added, err := b.AddBuddyWith(ctx, AddBuddyOptions{Invite: inv.Link, Greeting: "hi from the hills"})
	if err != nil || added.RequestErr != nil || added.Request.MeshNode != nodeA || added.Request.Layout != frame.LayoutMesh {
		t.Fatalf("add %+v %v", added, err)
	}
	ab := waitPendingIn(t, a, b)
	if r, err := a.store.Request(ctx, ab.ID); err != nil || r.Transport != "mesh" || r.Greeting != "hi from the hills" {
		t.Fatalf("alice's request %+v %v", r, err)
	}
	dms, ack := fcPackets(fb, nodeA)
	if dms == 0 || ack {
		t.Fatalf("%d DMs to alice's node, want_ack %v", dms, ack)
	}
	if n, _ := fcPackets(fb, mesh.BroadcastAddr); n != 0 {
		t.Fatalf("%d broadcasts as well as the DM", n)
	}
	if v := b.Metrics().Value("openaim_mesh_requests_sent_total"); v == 0 {
		t.Fatal("no mesh request counted")
	}

	// Bob's daemon sends it again meanwhile (RedeliverInterval); alice's
	// radio sends nothing at all until she accepts.
	time.Sleep(1500 * time.Millisecond)
	if n := answers(fa); n != 0 {
		t.Fatalf("alice's radio sent %d OpenAIM frames before she accepted", n)
	}
	if st := a.net.rt.Stats(); st.AcksSent != 0 || st.MeshDMSends != 0 || st.MeshBroadcasts != 0 {
		t.Fatalf("alice's router before she accepted: %+v", st)
	}

	if _, err := a.AcceptBuddy(ctx, b.Identity().String()); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "bob has alice's accept", func() bool {
		ba, err := b.store.BuddyByKey(ctx, a.Identity())
		return err == nil && ba.State == store.Accepted
	})
	waitUntil(t, "alice has bob's accept", func() bool {
		p, err := a.Peer(ctx, ab)
		return err == nil && p.PresenceKey != nil
	})
	if answers(fa) == 0 || dataPackets(fa, nodeB) == 0 {
		t.Fatal("alice's accept didn't go by mesh DM")
	}
	imRoundTrip(t, a, b)
}

// Two radio-only daemons (no IP transport at all) befriend by invite link
// and talk: bob's request goes as a DM to the node the link names, from
// the first send, and alice's radio sends nothing until she accepts.
func TestRadioOnlyBuddyRequestOverMesh(t *testing.T) {
	m := meshtest.NewMesh(meshtest.MeshOptions{Seed: 15})
	t.Cleanup(m.Close)
	fa, fb := m.NewRadio(nodeA), m.NewRadio(nodeB)
	a, b := newMeshDaemon(t, "alice", fa, radioOnly), newMeshDaemon(t, "bob", fb, radioOnly)
	checkNoIP(t, a)
	checkNoIP(t, b)

	inv, err := a.CreateInvite(InviteOptions{})
	if err != nil || inv.Invite.Mesh != nodeA || inv.Invite.Contact != "" {
		t.Fatalf("invite %+v %v", inv, err)
	}
	added, err := b.AddBuddyWith(ctx, AddBuddyOptions{Invite: inv.Link, Greeting: "no internet here"})
	if err != nil || added.RequestErr != nil || added.Request.Layout != frame.LayoutMesh {
		t.Fatalf("add %+v %v", added, err)
	}
	ab := waitPendingIn(t, a, b)
	if dms, ack := fcPackets(fb, nodeA); dms == 0 || ack {
		t.Fatalf("%d DMs to alice's node, want_ack %v", dms, ack)
	}
	if n := answers(fa); n != 0 {
		t.Fatalf("alice's radio sent %d OpenAIM frames before she accepted", n)
	}
	if _, err := a.AcceptBuddy(ctx, b.Identity().String()); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "bob has alice's accept", func() bool {
		ba, err := b.store.BuddyByKey(ctx, a.Identity())
		return err == nil && ba.State == store.Accepted
	})
	waitUntil(t, "alice has bob's accept", func() bool {
		p, err := a.Peer(ctx, ab)
		return err == nil && p.PresenceKey != nil
	})
	imRoundTrip(t, a, b)
}

// With no node for the recipient (an invite without one), the request is
// broadcast on the OpenAIM channel: the recipient takes it, a bystander's
// radio tries it and drops it, and the buddies still get together.
func TestRadioBuddyRequestBroadcast(t *testing.T) {
	m := meshtest.NewMesh(meshtest.MeshOptions{Seed: 12})
	t.Cleanup(m.Close)
	const nodeC uint32 = 0xC3C3C3C3
	fa, fb, fc := m.NewRadio(nodeA), m.NewRadio(nodeB), m.NewRadio(nodeC)
	a, b, c := newMeshDaemon(t, "alice", fa), newMeshDaemon(t, "bob", fb), newMeshDaemon(t, "carol", fc)

	link := invite.Invite{Key: a.Identity()}.String()
	added, err := b.AddBuddyWith(ctx, AddBuddyOptions{Invite: link})
	if err != nil || added.RequestErr != nil || added.Request.MeshNode != 0 {
		t.Fatalf("add %+v %v", added, err)
	}
	waitPendingIn(t, a, b)
	if n, _ := fcPackets(fb, mesh.BroadcastAddr); n == 0 {
		t.Fatal("no broadcast")
	}
	if n, _ := fcPackets(fb, nodeA); n != 0 {
		t.Fatalf("%d DMs to a node nobody named", n)
	}
	waitUntil(t, "carol tried it", func() bool { return c.FirstContactStats().Dropped > 0 })
	if bs, err := c.Buddies(ctx); err != nil || len(bs) != 0 {
		t.Fatalf("carol's buddies %+v %v", bs, err)
	}
	if answers(fa) != 0 || answers(fc) != 0 {
		t.Fatal("a radio answered the request")
	}
	if _, err := a.AcceptBuddy(ctx, b.Identity().String()); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "bob has alice's accept", func() bool {
		ba, err := b.store.BuddyByKey(ctx, a.Identity())
		return err == nil && ba.State == store.Accepted
	})
	imRoundTrip(t, a, b)
}

// An unanswered request goes by mesh again: redelivery resends the same
// frames (alice drops them as duplicates), and ResendRequest seals a new
// request that goes at once, which alice merges with the first.
func TestRadioBuddyRequestResend(t *testing.T) {
	m := meshtest.NewMesh(meshtest.MeshOptions{Seed: 13})
	t.Cleanup(m.Close)
	fa, fb := m.NewRadio(nodeA), m.NewRadio(nodeB)
	a, b := newMeshDaemon(t, "alice", fa), newMeshDaemon(t, "bob", fb)
	inv, err := a.CreateInvite(InviteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AddBuddyWith(ctx, AddBuddyOptions{Invite: inv.Link, Greeting: "one"}); err != nil {
		t.Fatal(err)
	}
	ab := waitPendingIn(t, a, b)
	first, _ := fcPackets(fb, nodeA)
	waitUntil(t, "bob's daemon sent it again", func() bool {
		n, _ := fcPackets(fb, nodeA)
		return n > first && a.FirstContactStats().Duplicates > 0
	})
	if r, _ := a.store.Request(ctx, ab.ID); r.Count != 1 {
		t.Fatalf("alice counts %d requests", r.Count)
	}

	before, _ := fcPackets(fb, nodeA)
	res, err := b.ResendRequest(ctx, a.Identity().String(), "two")
	if err != nil || res.RequestErr != nil || res.Request.MeshNode != nodeA {
		t.Fatalf("resend %+v %v", res, err)
	}
	waitUntil(t, "alice merged the new request", func() bool {
		r, err := a.store.Request(ctx, ab.ID)
		return err == nil && r.Count == 2 && r.Greeting == "two"
	})
	if n, _ := fcPackets(fb, nodeA); n <= before {
		t.Fatal("the new request didn't go by mesh")
	}
	if answers(fa) != 0 {
		t.Fatal("alice's radio answered")
	}
}

// A request too big for the mesh even trimmed (a full greeting) is IP-only:
// with no IP target it stays queued, and nothing goes on the air.
func TestRadioBuddyRequestIPOnly(t *testing.T) {
	m := meshtest.NewMesh(meshtest.MeshOptions{Seed: 14})
	t.Cleanup(m.Close)
	fa, fb := m.NewRadio(nodeA), m.NewRadio(nodeB)
	a, b := newMeshDaemon(t, "alice", fa), newMeshDaemon(t, "bob", fb)
	inv, err := a.CreateInvite(InviteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	added, err := b.AddBuddyWith(ctx, AddBuddyOptions{Invite: inv.Link, Greeting: strings.Repeat("g", body.MaxGreeting)})
	if err != nil || added.Request.Layout != frame.LayoutIP || added.RequestErr == nil {
		t.Fatalf("add %+v %v", added, err)
	}
	time.Sleep(500 * time.Millisecond)
	if n, _ := fcPackets(fb, nodeA); n != 0 {
		t.Fatalf("%d IP-layout requests on the air", n)
	}
	if n, _ := fcPackets(fb, mesh.BroadcastAddr); n != 0 {
		t.Fatalf("%d IP-layout requests on the air", n)
	}
}

// trimForMesh leaves out the recovery key, then CAPS, then IP addresses
// from the end, only as far as needed, keeping the mesh hint, the name and
// the greeting; a request whose name and greeting alone are too big can't
// be trimmed.
func TestTrimRequestForMesh(t *testing.T) {
	pid, err := lpeer.Decode(testPeerID(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	var addrs [][]byte
	for i := range body.MaxAddrs {
		a := ma.StringCast("/ip4/198.51.100." + string(rune('1'+i)) + "/udp/4001/quic-v1")
		addrs = append(addrs, a.Bytes())
	}
	reach := &pb.Reach{Seq: 1, IssuedAt: 1, ExpiresAt: 2, Ip: []*pb.IPHint{{PeerId: []byte(pid), Addrs: addrs}},
		Mesh: &pb.MeshHint{NodeNum: nodeA}}
	req := &pb.BuddyRequest{DisplayName: "bob", Greeting: strings.Repeat("hi ", 20), Reach: reach,
		RecoveryKey: bytes.Repeat([]byte{9}, 32), Caps: caps()}
	ts := uint32(1000)
	full, err := requestInner(req, ts)
	if err != nil || len(full) <= frame.FirstContactMaxInner(frame.LayoutMesh) {
		t.Fatalf("the full request (%d bytes, %v) should not fit the mesh", len(full), err)
	}
	raw, left := trimForMesh(req, ts)
	if raw == nil || len(raw) > frame.FirstContactMaxInner(frame.LayoutMesh) {
		t.Fatalf("trimmed to %d bytes", len(raw))
	}
	if len(left) < 3 || left[0] != "recovery key" || left[1] != "caps" || !strings.HasSuffix(left[2], "IP addresses") {
		t.Fatalf("left out %q", left)
	}
	if req.RecoveryKey == nil || len(req.Reach.Ip[0].Addrs) != body.MaxAddrs {
		t.Fatal("trimming changed the original")
	}
	in, err := frame.ParseInner(raw)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := body.Unmarshal(frame.BuddyRequest, in.Body)
	if err != nil {
		t.Fatal(err)
	}
	got := msg.(*pb.BuddyRequest)
	if got.GetDisplayName() != "bob" || got.GetGreeting() != req.Greeting || got.GetReach().GetMesh().GetNodeNum() != nodeA ||
		got.RecoveryKey != nil || got.Caps != nil || len(got.GetReach().GetIp()) != 1 ||
		len(got.GetReach().GetIp()[0].GetAddrs()) == 0 || len(got.GetReach().GetIp()[0].GetAddrs()) >= body.MaxAddrs {
		t.Fatalf("trimmed request %v", got)
	}
	if !bytes.Equal(got.GetReach().GetIp()[0].GetAddrs()[0], addrs[0]) {
		t.Fatal("the first address went before the last")
	}

	// Only the recovery key needs to go.
	small := &pb.BuddyRequest{DisplayName: "bob", Greeting: strings.Repeat("x", 150), RecoveryKey: bytes.Repeat([]byte{9}, 32)}
	if raw, left := trimForMesh(small, ts); raw == nil || len(left) != 1 {
		t.Fatalf("small request: %d bytes, left out %q", len(raw), left)
	}

	big := &pb.BuddyRequest{DisplayName: strings.Repeat("n", body.MaxDisplayName), Greeting: strings.Repeat("g", body.MaxGreeting),
		Reach: reach}
	if raw, _ := trimForMesh(big, ts); raw != nil {
		t.Fatalf("a full name and greeting trimmed to %d bytes", len(raw))
	}
}

// Mesh sends of one request back off: at once, then base later, then twice
// the gap each time, up to RequestMeshMaxGap; another request has its own.
func TestMeshRequestBackoff(t *testing.T) {
	var q meshRequests
	t0 := time.Unix(1_700_000_000, 0)
	base := 10 * time.Minute
	at := t0
	if !q.due("a", at) || !q.take("a", at, base) {
		t.Fatal("first send held")
	}
	if q.due("a", at.Add(base-time.Second)) || q.take("a", at.Add(base-time.Second), base) {
		t.Fatal("second send before the base gap")
	}
	if !q.take("b", at, base) {
		t.Fatal("another request held")
	}
	gap := base
	for range 10 {
		at = at.Add(gap)
		if !q.take("a", at, base) {
			t.Fatalf("send at %v held", at.Sub(t0))
		}
		gap = min(2*gap, RequestMeshMaxGap)
		if q.due("a", at.Add(gap-time.Second)) {
			t.Fatalf("due %v after a send at %v", gap-time.Second, at.Sub(t0))
		}
	}
	if gap != RequestMeshMaxGap {
		t.Fatalf("gap %v", gap)
	}
	// The table is bounded: the entry due soonest makes room.
	for i := range maxMeshRequests + 10 {
		q.take(string(rune(0x100+i)), t0, base)
	}
	if len(q.m) > maxMeshRequests {
		t.Fatalf("%d entries", len(q.m))
	}
}
