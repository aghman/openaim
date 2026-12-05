package router

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/store"
	pb "github.com/aghman/openaim/internal/wirepb"
)

func heard(node uint32, hops int) MeshDest { return MeshDest{State: MeshHeard, Node: node, Hops: hops} }

var unknownNode = MeshDest{State: MeshUnknown, Hops: -1}

// fragIndex is a frame's fragment index.
func fragIndex(t *testing.T, f []byte) int {
	t.Helper()
	hd, err := frame.ParseHeader(f)
	if err != nil {
		t.Fatal(err)
	}
	return hd.Index
}

func lastEvent(t *testing.T, h *harness, id int64) Event {
	t.Helper()
	var last *Event
	for _, e := range h.events.all() {
		if e.OutboxID == id {
			last = &e
		}
	}
	if last == nil {
		t.Fatalf("no events for outbox entry %d", id)
	}
	return *last
}

// The send policy (design §7.2): IP first, then the mesh DM path, then the
// broadcast fallback when the node number is unknown, else queued.
func TestMeshPolicyOrder(t *testing.T) {
	for _, tc := range []struct {
		name string
		ip   bool
		dest MeshDest
		down bool
		want string
	}{
		{"IP beats the mesh", true, heard(7, 1), false, "ip"},
		{"mesh DM beats broadcast", false, heard(7, 1), false, "dm"},
		{"no node number: broadcast", false, unknownNode, false, "broadcast"},
		{"node not heard recently: queued", false, MeshDest{State: MeshNotHeard, Node: 7, Hops: -1}, false, "none"},
		{"buddy has no radio: queued", false, MeshDest{State: MeshNoRadio, Hops: -1}, false, "none"},
		{"our radio is down: queued", false, heard(7, 1), true, "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMeshHarness(t, nil)
			h.mesh.setDown(tc.down)
			h.reach.setMesh(h.buddy, tc.dest)
			if tc.ip {
				h.reach.set(h.buddy, Route{Peer: h.peer, Live: true})
			}
			m := h.enqueue(520)
			h.settle()
			ip, mesh := h.tr.data(), h.mesh.data()
			got := "none"
			switch {
			case len(ip) > 0 && len(mesh) > 0:
				t.Fatalf("sent on IP (%d) and the mesh (%d)", len(ip), len(mesh))
			case len(ip) > 0:
				got = "ip"
			case len(mesh) > 0 && mesh[0].dm:
				got = "dm"
				if mesh[0].node != 7 {
					t.Fatalf("DM to node %d", mesh[0].node)
				}
			case len(mesh) > 0:
				got = "broadcast"
			}
			if got != tc.want {
				t.Fatalf("sent by %s, want %s", got, tc.want)
			}
			if len(mesh) > 0 && !slices.EqualFunc(mesh[0].frames, m.Frames, bytes.Equal) {
				t.Fatal("mesh send isn't the stored frames")
			}
			o := h.outgoing(m.ID)
			if tc.want == "none" && (o.Attempts != 0 || o.State != store.Queued) {
				t.Fatalf("queued message: %d attempts, %s", o.Attempts, o.State)
			}
		})
	}
}

// A message sealed in the IP layout never goes on the mesh; the router says
// once that it waits for an IP route.
func TestIPLayoutNeverOnMesh(t *testing.T) {
	for _, dest := range []MeshDest{heard(7, 0), unknownNode} {
		t.Run(dest.State.String(), func(t *testing.T) {
			h := newMeshHarness(t, nil)
			h.reach.setMesh(h.buddy, dest)
			m := h.enqueueIP(1000)
			h.settle()
			h.r.Kick(h.buddy)
			h.r.MeshRouteChanged(h.buddy)
			h.settle()
			h.advance(time.Hour, time.Minute)
			if n := len(h.mesh.all()); n != 0 {
				t.Fatalf("%d mesh sends of an IP-layout message", n)
			}
			var waits int
			for _, e := range h.events.all() {
				if e.OutboxID == m.ID && e.Waiting == WaitIPOnly {
					waits++
					if e.State != Queued {
						t.Fatalf("waiting event %+v", e)
					}
				}
			}
			if waits != 1 {
				t.Fatalf("%d ip-only events, want 1", waits)
			}
			// A mesh-layout message to the same buddy still goes.
			h.enqueue(10)
			h.settle()
			if n := len(h.mesh.data()); n != 1 {
				t.Fatalf("%d mesh sends of a mesh-layout message", n)
			}
			// Once there is an IP route it goes (first: it is the oldest).
			h.routeUp()
			if d := h.tr.data(); len(d) == 0 || !bytes.Equal(d[0].frames[0], m.Frames[0]) {
				t.Fatalf("IP sends once the route is up: %d", len(d))
			}
		})
	}
}

// A failed IP send falls through to the mesh in the same flush; IP is tried
// again after its backoff.
func TestIPFailureFallsBackToMesh(t *testing.T) {
	h := newMeshHarness(t, noJitter)
	h.tr.setFail(errors.New("unreachable"))
	h.reach.set(h.buddy, Route{Peer: h.peer})
	h.reach.setMesh(h.buddy, heard(7, 0))
	m := h.enqueue(10)
	h.settle()
	if s := h.tr.all(); len(s) != 1 || s[0].err == nil {
		t.Fatalf("IP sends %+v", s)
	}
	if d := h.mesh.data(); len(d) != 1 || !d[0].dm {
		t.Fatalf("mesh sends %+v", d)
	}
	o := h.outgoing(m.ID)
	if o.State != store.Acked || o.SentRoute != RouteMesh {
		t.Fatalf("after the DM: %s via %q", o.State, o.SentRoute)
	}
}

// Every fragment acked by the buddy's radio is delivered: Acked with route
// mesh, and no app ACK is waited for.
func TestMeshDMDelivered(t *testing.T) {
	h := newMeshHarness(t, nil)
	h.reach.setMesh(h.buddy, heard(7, 2))
	start := time.UnixMilli(h.clock.Now().UnixMilli())
	m := h.enqueue(520)
	h.settle()
	o := h.outgoing(m.ID)
	if o.State != store.Acked || o.AckedMask != 0b1111 {
		t.Fatalf("after the DM: %s %04b", o.State, o.AckedMask)
	}
	if st := h.events.states(m.ID); !slices.Equal(st, []DeliveryState{Sent, Acked}) {
		t.Fatalf("events %v", st)
	}
	if e := lastEvent(t, h, m.ID); e.Route != RouteMesh || !e.FirstSent.Equal(start) || e.Attempts != 1 {
		t.Fatalf("acked event %+v", e)
	}
	h.advance(time.Hour, time.Minute)
	if n := len(h.mesh.all()); n != 1 {
		t.Fatalf("%d mesh sends of a delivered message", n)
	}
	if s := h.r.Stats(); s.MeshDMSends != 1 || s.MeshDMFailed != 0 || s.MeshFramesSent != 4 || s.Sends != 1 {
		t.Fatalf("stats %+v", s)
	}
}

// After a firmware failure: one retry of the unacked frames after the long
// backoff, then nothing until a reachability update.
func TestMeshDMFailureRetriesOnceThenQueues(t *testing.T) {
	h := newMeshHarness(t, nil)
	const hops = 1
	h.reach.setMesh(h.buddy, heard(7, hops))
	lose := true
	h.mesh.mu.Lock()
	h.mesh.dmAck = func(f []byte) bool {
		hd, _ := frame.ParseHeader(f)
		return !(lose && hd.Index == 2)
	}
	h.mesh.mu.Unlock()
	m := h.enqueue(520)
	h.settle()
	calls := h.mesh.data()
	if len(calls) != 1 || len(calls[0].frames) != 4 {
		t.Fatalf("first DM: %+v", calls)
	}
	if o := h.outgoing(m.ID); o.State != store.Queued || o.AckedMask != 0b1011 {
		t.Fatalf("after the first DM: %s %04b", o.State, o.AckedMask)
	}
	backoff := MeshTiming{}.DMRetryBackoff(1, hops)
	if backoff != 2*time.Minute {
		t.Fatalf("backoff %v", backoff)
	}
	h.advance(backoff-time.Second, 10*time.Second)
	if n := len(h.mesh.all()); n != 1 {
		t.Fatalf("%d DMs during the backoff", n)
	}
	h.advance(2*time.Second, time.Second)
	calls = h.mesh.data()
	if len(calls) != 2 || len(calls[1].frames) != 1 || !bytes.Equal(calls[1].frames[0], m.Frames[2]) {
		t.Fatalf("the retry should be exactly fragment 2: %d calls", len(calls))
	}
	if got := calls[1].at.Sub(calls[0].at); got != backoff {
		t.Fatalf("retry after %v, want %v", got, backoff)
	}
	h.advance(6*time.Hour, 5*time.Minute)
	if n := len(h.mesh.all()); n != 2 {
		t.Fatalf("%d DMs: the round should be over after one retry", n)
	}
	if s := h.r.Stats(); s.MeshDMFailed != 2 || s.MeshRoundsSpent != 1 {
		t.Fatalf("stats %+v", s)
	}
	if o := h.outgoing(m.ID); o.State != store.Queued || o.Attempts != 2 {
		t.Fatalf("after the round: %s, %d attempts", o.State, o.Attempts)
	}

	// A new authenticated mesh hint: a new round, which gets it through.
	lose = false
	h.r.MeshRouteChanged(h.buddy)
	h.settle()
	calls = h.mesh.data()
	if len(calls) != 3 || len(calls[2].frames) != 1 {
		t.Fatalf("after the update: %d calls", len(calls))
	}
	if e := lastEvent(t, h, m.ID); e.State != Acked || e.Route != RouteMesh {
		t.Fatalf("event %+v", e)
	}
}

// A DM that fails outright (the radio errs) counts against the round too.
func TestMeshDMErrorCounts(t *testing.T) {
	h := newMeshHarness(t, nil)
	h.reach.setMesh(h.buddy, heard(7, 0))
	h.mesh.setFail(errors.New("radio gone"))
	m := h.enqueue(10)
	h.settle()
	h.advance(time.Hour, time.Minute)
	if n := len(h.mesh.all()); n != MaxDMAttempts {
		t.Fatalf("%d DM calls, want %d", n, MaxDMAttempts)
	}
	if o := h.outgoing(m.ID); o.Attempts != 0 {
		t.Fatalf("a DM that never went out was recorded: %d attempts", o.Attempts)
	}
	if s := h.r.Stats(); s.SendFailures != MaxDMAttempts {
		t.Fatalf("stats %+v", s)
	}
}

// An IP route appearing during the DM backoff wins at once.
func TestIPWinsDuringDMBackoff(t *testing.T) {
	h := newMeshHarness(t, nil)
	h.reach.setMesh(h.buddy, heard(7, 0))
	h.mesh.mu.Lock()
	h.mesh.dmAck = func(f []byte) bool { return fragIndex(t, f) != 1 }
	h.mesh.mu.Unlock()
	m := h.enqueue(300) // 2 fragments
	h.settle()
	h.advance(10*time.Second, time.Second)
	h.routeUp()
	ip := h.tr.data()
	if len(ip) != 1 || len(ip[0].frames) != 1 || !bytes.Equal(ip[0].frames[0], m.Frames[1]) {
		t.Fatalf("IP sends %+v", ip)
	}
	h.ack(m.MsgID, 0b10)
	if o := h.outgoing(m.ID); o.State != store.Acked || o.SentRoute != "" && o.SentRoute != RouteMesh {
		t.Fatalf("after the IP ACK: %+v", o)
	}
	h.advance(time.Hour, time.Minute)
	if n := len(h.mesh.all()); n != 1 {
		t.Fatalf("%d mesh sends", n)
	}
}

// Broadcast: only the fragments the ACK bitmap lacks are sent again, as
// soon as the ACK says so.
func TestMeshBroadcastSelectiveRepeat(t *testing.T) {
	h := newMeshHarness(t, nil)
	m := h.enqueue(520)
	h.settle()
	calls := h.mesh.data()
	if len(calls) != 1 || calls[0].dm || len(calls[0].frames) != 4 {
		t.Fatalf("first broadcast %+v", calls)
	}
	h.ack(m.MsgID, 0b1011)
	calls = h.mesh.data()
	if len(calls) != 2 || len(calls[1].frames) != 1 || !bytes.Equal(calls[1].frames[0], m.Frames[2]) {
		t.Fatalf("the repeat should be exactly fragment 2: %d calls", len(calls))
	}
	h.ack(m.MsgID, 0b0100)
	o := h.outgoing(m.ID)
	if o.State != store.Acked || o.Attempts != 2 {
		t.Fatalf("after the ACK: %s, %d attempts", o.State, o.Attempts)
	}
	if e := lastEvent(t, h, m.ID); e.Route != RouteMesh {
		t.Fatalf("event %+v", e)
	}
	h.advance(time.Hour, time.Minute)
	if n := len(h.mesh.all()); n != 2 {
		t.Fatalf("%d broadcasts", n)
	}
}

// Broadcast without ACKs: MaxBroadcastAttempts sends, each after the
// hop- and preset-scaled timeout, then queued until a reachability update.
func TestMeshBroadcastAttemptCap(t *testing.T) {
	h := newMeshHarness(t, nil)
	m := h.enqueue(520)
	h.settle()
	timeout := MeshTiming{}.BroadcastAckTimeout(4, DefaultMeshHops)
	if timeout != 96*time.Second {
		t.Fatalf("timeout %v", timeout)
	}
	h.advance(2*time.Hour, 2*time.Second)
	calls := h.mesh.data()
	if len(calls) != MaxBroadcastAttempts {
		t.Fatalf("%d broadcasts, want %d", len(calls), MaxBroadcastAttempts)
	}
	for i := 1; i < len(calls); i++ {
		if got := calls[i].at.Sub(calls[i-1].at); got != timeout {
			t.Fatalf("broadcast %d after %v, want %v", i, got, timeout)
		}
		if len(calls[i].frames) != 4 {
			t.Fatalf("broadcast %d: %d frames", i, len(calls[i].frames))
		}
	}
	if s := h.r.Stats(); s.MeshRoundsSpent != 1 || s.MeshBroadcasts != 3 || s.Retries != 2 {
		t.Fatalf("stats %+v", s)
	}
	if o := h.outgoing(m.ID); o.State != store.Queued || o.Attempts != 3 {
		t.Fatalf("%s, %d attempts", o.State, o.Attempts)
	}
	h.r.MeshRouteChanged(h.buddy)
	h.settle()
	if n := len(h.mesh.data()); n != 4 {
		t.Fatalf("%d broadcasts after a reachability update", n)
	}
}

// A failed broadcast backs the buddy's mesh sends off, like a Transport
// failure; it costs no attempt.
func TestMeshBroadcastFailureBacksOff(t *testing.T) {
	h := newMeshHarness(t, func(c *Config) { c.Jitter = -1; c.AckTimeout = time.Second })
	h.mesh.setFail(errors.New("radio busy"))
	a, b := h.enqueue(10), h.enqueue(10)
	h.settle()
	if n := len(h.mesh.all()); n != 1 {
		t.Fatalf("%d broadcasts: a failure should stop the round", n)
	}
	h.advance(900*time.Millisecond, 100*time.Millisecond)
	if n := len(h.mesh.all()); n != 1 {
		t.Fatalf("%d broadcasts during the backoff", n)
	}
	h.mesh.setFail(nil)
	h.advance(200*time.Millisecond, 100*time.Millisecond)
	if d := h.mesh.data(); len(d) != 2 || !bytes.Equal(d[0].frames[0], a.Frames[0]) || !bytes.Equal(d[1].frames[0], b.Frames[0]) {
		t.Fatalf("after the backoff: %d broadcasts", len(d))
	}
	if o := h.outgoing(a.ID); o.Attempts != 1 {
		t.Fatalf("%d attempts", o.Attempts)
	}
}

// Broadcasts awaiting their ACK count toward the window.
func TestMeshBroadcastWindow(t *testing.T) {
	h := newMeshHarness(t, func(c *Config) { c.Window = 2 })
	a, b, c := h.enqueue(10), h.enqueue(10), h.enqueue(10)
	h.settle()
	if n := len(h.mesh.data()); n != 2 {
		t.Fatalf("%d broadcasts with a window of 2", n)
	}
	h.ack(a.MsgID, 1)
	calls := h.mesh.data()
	if len(calls) != 3 || !bytes.Equal(calls[2].frames[0], c.Frames[0]) {
		t.Fatalf("%d broadcasts after an ACK", len(calls))
	}
	_ = b
}

// One mesh path per attempt: a node number learned while a broadcast awaits
// its ACK is used only once that wait is over.
func TestOneMeshPathPerAttempt(t *testing.T) {
	h := newMeshHarness(t, nil)
	m := h.enqueue(10)
	h.settle()
	timeout := MeshTiming{}.BroadcastAckTimeout(1, DefaultMeshHops)
	h.reach.setMesh(h.buddy, heard(9, 0))
	h.r.MeshRouteChanged(h.buddy)
	h.settle()
	h.advance(timeout-2*time.Second, time.Second)
	if calls := h.mesh.data(); len(calls) != 1 || calls[0].dm {
		t.Fatalf("calls during the broadcast's flight: %+v", calls)
	}
	h.advance(3*time.Second, time.Second)
	calls := h.mesh.data()
	if len(calls) != 2 || !calls[1].dm || calls[1].node != 9 {
		t.Fatalf("after the flight: %+v", calls)
	}
	if o := h.outgoing(m.ID); o.State != store.Acked {
		t.Fatalf("state %s", o.State)
	}
}

// The radio coming up flushes queued messages onto the mesh.
func TestRadioChanged(t *testing.T) {
	h := newMeshHarness(t, nil)
	h.mesh.setDown(true)
	h.reach.setMesh(h.buddy, heard(7, 0))
	m := h.enqueue(10)
	h.settle()
	if n := len(h.mesh.all()); n != 0 {
		t.Fatalf("%d sends with the radio down", n)
	}
	h.mesh.setDown(false)
	if err := h.r.RadioChanged(bg); err != nil {
		t.Fatal(err)
	}
	h.settle()
	if o := h.outgoing(m.ID); o.State != store.Acked {
		t.Fatalf("state %s", o.State)
	}
}

// After a restart, a message last sent on the mesh isn't put on the air
// again before a broadcast's ACK could have come back.
func TestMeshRestartWaits(t *testing.T) {
	h := newMeshHarness(t, nil)
	m := h.enqueue(10)
	h.settle()
	h.restart()
	timeout := MeshTiming{}.BroadcastAckTimeout(1, DefaultMeshHops)
	h.advance(timeout-2*time.Second, time.Second)
	if n := len(h.mesh.data()); n != 1 {
		t.Fatalf("%d broadcasts before the timeout", n)
	}
	h.advance(3*time.Second, time.Second)
	if n := len(h.mesh.data()); n != 2 {
		t.Fatalf("%d broadcasts after the timeout", n)
	}
	_ = m
}

// deliverVia passes frames through our Receiver into the router as having
// arrived via the route.
func (b *buddySide) deliverVia(via Arrival, frames ...[]byte) {
	for _, f := range frames {
		res, err := b.recv.Accept(f)
		if err != nil {
			b.t.Fatal(err)
		}
		b.h.r.Received(bg, b.h.buddy, res, via)
	}
}

// ACKs go back the way the frame came (design §7.5, §8.8).
func TestAckPolicyByArrival(t *testing.T) {
	const unknownType = frame.ContentType(20)
	for _, tc := range []struct {
		name     string
		via      Arrival
		ct       frame.ContentType
		ip, mesh int // ACK messages expected per route
	}{
		{"IP", ViaIP, frame.IM, 1, 0},
		{"mesh DM", ViaMeshDM, frame.IM, 0, 0},
		{"mesh broadcast", ViaMeshBroadcast, frame.IM, 0, 1},
		{"unknown type by broadcast", ViaMeshBroadcast, unknownType, 1, 0},
		{"unknown type over IP", ViaIP, unknownType, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMeshHarness(t, nil)
			h.routeUp()
			b := newBuddySide(t, h)
			msg := b.seal(tc.ct, frame.FlagAckRequested, bytes.Repeat([]byte("x"), 200)) // 2 fragments
			b.deliverVia(tc.via, msg.Frames[0], msg.Frames[1])
			h.advance(time.Minute, time.Second)
			ip, mesh := h.tr.acks(t), h.mesh.acks(t)
			if len(ip) != tc.ip || len(mesh) != tc.mesh {
				t.Fatalf("%d IP ACKs, %d mesh ACKs; want %d, %d", len(ip), len(mesh), tc.ip, tc.mesh)
			}
			for _, a := range append(ip, mesh...) {
				if e := a.GetEntries(); len(e) != 1 || !bytes.Equal(e[0].GetMsgId(), msg.MsgID[:]) || e[0].GetHave() != 0b11 {
					t.Fatalf("ACK %v", e)
				}
			}
			// A duplicate is re-acked the same way (never on mesh for an
			// unknown type).
			b.deliverVia(tc.via, msg.Frames[0])
			h.advance(time.Minute, time.Second)
			if n, m := len(h.tr.acks(t)), len(h.mesh.acks(t)); n != 2*tc.ip || m != 2*tc.mesh {
				t.Fatalf("after a duplicate: %d IP ACKs, %d mesh ACKs", n, m)
			}
		})
	}
}

// A partial message by broadcast is acked by broadcast (selective repeat
// needs the bitmap); one by DM isn't acked at all.
func TestPartialAckByArrival(t *testing.T) {
	h := newMeshHarness(t, nil)
	h.routeUp()
	b := newBuddySide(t, h)
	bc := b.seal(frame.IM, frame.FlagAckRequested, bytes.Repeat([]byte("b"), 200))
	dm := b.seal(frame.IM, frame.FlagAckRequested, bytes.Repeat([]byte("d"), 200))
	b.deliverVia(ViaMeshBroadcast, bc.Frames[1])
	b.deliverVia(ViaMeshDM, dm.Frames[1])
	h.advance(time.Minute, time.Second)
	if n := len(h.tr.acks(t)); n != 0 {
		t.Fatalf("%d IP ACKs", n)
	}
	acks := h.mesh.acks(t)
	if len(acks) != 1 || len(acks[0].GetEntries()) != 1 || !bytes.Equal(acks[0].GetEntries()[0].GetMsgId(), bc.MsgID[:]) ||
		acks[0].GetEntries()[0].GetHave() != 0b10 {
		t.Fatalf("mesh ACKs %v", acks)
	}
}

// ACKs and unrequested messages by broadcast aren't acked; an ACK is
// applied.
func TestNoMeshAckForAcks(t *testing.T) {
	h := newMeshHarness(t, nil)
	b := newBuddySide(t, h)
	m := h.enqueue(10)
	h.settle()
	ack := b.seal(frame.Ack, 0, mustMarshalAck(t, m.MsgID, 1))
	presence := b.seal(frame.Presence, 0, []byte{8, 1})
	b.deliverVia(ViaMeshBroadcast, ack.Frames...)
	b.deliverVia(ViaMeshBroadcast, presence.Frames...)
	h.advance(time.Minute, time.Second)
	if a := h.mesh.acks(t); len(a) != 0 {
		t.Fatalf("%d mesh ACKs", len(a))
	}
	if o := h.outgoing(m.ID); o.State != store.Acked || o.SentRoute != RouteMesh {
		t.Fatalf("%s via %q", o.State, o.SentRoute)
	}
}

// A mesh ACK waits for a message's fragments, which come seconds apart, and
// carries at most MaxMeshAckEntries entries, in one frame.
func TestMeshAckCoalescing(t *testing.T) {
	h := newMeshHarness(t, nil)
	b := newBuddySide(t, h)
	tm := MeshTiming{}.withDefaults()
	msg := b.seal(frame.IM, frame.FlagAckRequested, bytes.Repeat([]byte("x"), 600)) // 4 fragments
	for _, f := range msg.Frames {
		b.deliverVia(ViaMeshBroadcast, f)
		h.advance(tm.FrameAirtime, time.Second)
	}
	h.advance(tm.AckDelay, time.Second)
	acks := h.mesh.acks(t)
	if len(acks) != 1 || acks[0].GetEntries()[0].GetHave() != 0b1111 {
		t.Fatalf("mesh ACKs %v", acks)
	}

	// The wait is capped: a trickle of messages, each restarting it, is
	// acked 4 AckDelays after the first.
	start := h.clock.Now()
	for i := range 6 {
		s := b.seal(frame.IM, frame.FlagAckRequested, []byte{'t', byte(i)})
		b.deliverVia(ViaMeshBroadcast, s.Frames...)
		h.advance(tm.AckDelay-time.Second, time.Second)
	}
	h.advance(tm.AckDelay, time.Second)
	calls := h.mesh.all()
	acks = h.mesh.acks(t)
	if len(calls) != 3 || len(acks) != 3 {
		t.Fatalf("%d mesh ACKs for the trickle", len(acks)-1)
	}
	if got := calls[1].at.Sub(start); got != 4*tm.AckDelay {
		t.Fatalf("first trickle ACK after %v, want %v", got, 4*tm.AckDelay)
	}
	if len(acks[1].GetEntries()) != 5 || len(acks[2].GetEntries()) != 1 {
		t.Fatalf("trickle ACKs of %d and %d entries", len(acks[1].GetEntries()), len(acks[2].GetEntries()))
	}

	// Many messages: full ACKs go at once, 8 entries each.
	before := len(acks)
	for i := range 10 {
		s := b.seal(frame.IM, frame.FlagAckRequested, []byte{'z', byte(i)})
		b.deliverVia(ViaMeshBroadcast, s.Frames...)
	}
	h.settle()
	acks = h.mesh.acks(t)
	if len(acks) != before+1 || len(acks[before].GetEntries()) != MaxMeshAckEntries {
		t.Fatalf("a full mesh ACK should go at once: %d ACKs", len(acks)-before)
	}
	h.advance(tm.AckDelay, time.Second)
	acks = h.mesh.acks(t)
	if len(acks) != before+2 || len(acks[before+1].GetEntries()) != 2 {
		t.Fatalf("%d ACKs after the delay", len(acks)-before)
	}
	if s := h.r.Stats(); s.MeshAcksSent != uint64(len(acks)) {
		t.Fatalf("stats %+v", s)
	}
}

// Without a radio, mesh ACKs are dropped.
func TestMeshAckWithoutRadioDropped(t *testing.T) {
	h := newMeshHarness(t, nil)
	h.mesh.setDown(true)
	b := newBuddySide(t, h)
	s := b.seal(frame.IM, frame.FlagAckRequested, []byte("z"))
	b.deliverVia(ViaMeshBroadcast, s.Frames...)
	h.advance(time.Minute, time.Second)
	if n := len(h.mesh.all()); n != 0 {
		t.Fatalf("%d mesh sends", n)
	}
	if st := h.r.Stats(); st.AckNoRoute != 1 || st.AckEntriesDropped != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// A mesh ACK applied by HandleAck kicks a message out of its flight only if
// it changed the bitmap.
func TestMeshUnchangedAckWaits(t *testing.T) {
	h := newMeshHarness(t, nil)
	m := h.enqueue(520)
	h.settle()
	h.ack(m.MsgID, 0b0001)
	h.ack(m.MsgID, 0b0001) // nothing new
	calls := h.mesh.data()
	if len(calls) != 2 || len(calls[1].frames) != 3 {
		t.Fatalf("%d broadcasts", len(calls))
	}
	if _, _, err := h.r.HandleAck(bg, h.buddy, &pb.Ack{Entries: []*pb.AckEntry{{MsgId: m.MsgID[:], Have: 1}}}); err != nil {
		t.Fatal(err)
	}
	h.settle()
	if n := len(h.mesh.data()); n != 2 {
		t.Fatalf("%d broadcasts after a repeated ACK", n)
	}
}

// A router with no IP transport (a radio-only daemon) never takes an IP
// route, whatever the reachability says: messages go by the mesh, an
// IP-layout one waits as IP-only, and an ACK for an IP arrival has no
// route. One with neither a Transport nor a Mesh is refused.
func TestNoIPTransport(t *testing.T) {
	h := newMeshHarness(t, func(c *Config) { c.Transport = nil })
	h.reach.set(h.buddy, Route{Peer: h.peer, Live: true})
	h.reach.setMesh(h.buddy, heard(7, 0))
	m := h.enqueue(10)
	ipOnly := h.enqueueIP(1000)
	h.settle()
	if d := h.mesh.data(); len(d) != 1 || !d[0].dm {
		t.Fatalf("mesh sends %+v", d)
	}
	if o := h.outgoing(m.ID); o.State != store.Acked || o.SentRoute != RouteMesh {
		t.Fatalf("mesh-layout message: %s via %q", o.State, o.SentRoute)
	}
	if o := h.outgoing(ipOnly.ID); o.State != store.Queued || o.Attempts != 0 {
		t.Fatalf("IP-layout message: %s, %d attempts", o.State, o.Attempts)
	}
	if e := lastEvent(t, h, ipOnly.ID); e.Waiting != WaitIPOnly {
		t.Fatalf("IP-layout message's last event %+v", e)
	}
	b := newBuddySide(t, h)
	msg := b.seal(frame.IM, frame.FlagAckRequested, []byte("hi"))
	b.deliverVia(ViaIP, msg.Frames...)
	h.advance(time.Minute, time.Second)
	if n := len(h.tr.all()); n != 0 {
		t.Fatalf("%d sends on the IP transport", n)
	}
	if st := h.r.Stats(); st.AckNoRoute != 1 {
		t.Fatalf("ACKs without a route: %d", st.AckNoRoute)
	}

	if _, err := New(Config{Store: h.st, Reach: h.reach, Seal: fakeSeal}); err == nil {
		t.Fatal("a router with no Transport and no Mesh")
	}
}
