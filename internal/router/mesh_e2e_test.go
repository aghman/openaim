package router

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/store"
	pb "github.com/aghman/openaim/internal/wirepb"
)

// TestMeshBroadcastLostFragmentRepaired is selective repeat on the mesh
// broadcast path, end to end: B's node number is unknown to A, fragment 2
// of 4 is lost on the air, B's ACK (by mesh broadcast, one mesh frame)
// carries its bitmap, and A sends only fragment 2 again.
func TestMeshBroadcastLostFragmentRepaired(t *testing.T) {
	c := newFakeClock()
	jobs := new(atomic.Int64)
	kAB, kBA := randKey(t), randKey(t)
	a := newNode(t, c, jobs, kAB, kBA, 2, withRadio)
	b := newNode(t, c, jobs, kBA, kAB, 1, withRadio)
	var dropped atomic.Bool
	a.mesh.deliver = func(via Arrival, frames [][]byte) {
		var pass [][]byte
		for _, f := range frames {
			if h, _ := frame.ParseHeader(f); h.Index == 2 && dropped.CompareAndSwap(false, true) {
				continue
			}
			pass = append(pass, f)
		}
		b.receiveMesh(via, pass)
	}
	b.mesh.deliver = func(via Arrival, frames [][]byte) { a.receiveMesh(via, frames) }

	m := enqueueTo(t, a.st, a.r, c, a.buddy, kAB, 520)
	settle(t, c, jobs)
	for range 60 {
		c.Advance(time.Second)
		settle(t, c, jobs)
	}
	if o, _ := a.st.Outgoing(context.Background(), m.ID); o.State != store.Acked || o.SentRoute != RouteMesh {
		t.Fatalf("state %s via %q", o.State, o.SentRoute)
	}
	sends := a.mesh.data()
	if len(sends) != 2 || sends[0].dm || len(sends[0].frames) != 4 || len(sends[1].frames) != 1 {
		t.Fatalf("A's broadcasts: %d; the repeat should carry exactly the lost fragment", len(sends))
	}
	if h, _ := frame.ParseHeader(sends[1].frames[0]); h.Index != 2 {
		t.Fatalf("repeated fragment %d", h.Index)
	}
	checkFrames(t, a.st, a.buddy, []sendRec{{frames: sends[0].frames}, {frames: sends[1].frames}})
	b.mu.Lock()
	n := b.delivered[m.MsgID]
	b.mu.Unlock()
	if n != 1 {
		t.Fatalf("delivered %d times", n)
	}
	acks := b.mesh.all()
	if len(acks) != 2 {
		t.Fatalf("B sent %d mesh ACKs, want 2 (partial, then complete)", len(acks))
	}
	for _, s := range acks {
		if s.dm || len(s.frames) != 1 {
			t.Fatalf("B's ACK: DM %v, %d frames", s.dm, len(s.frames))
		}
		if h, err := frame.ParseHeader(s.frames[0]); err != nil || h.Layout != frame.LayoutMesh || h.Count != 1 {
			t.Fatalf("B's ACK isn't one mesh-layout frame: %+v %v", h, err)
		}
	}
	if n := len(a.tr.all()) + len(b.tr.all()); n != 0 {
		t.Fatalf("%d IP sends", n)
	}
	if s := a.r.Stats(); s.AckEntriesIn != 2 || s.UnknownAcks != 0 {
		t.Fatalf("A stats %+v", s)
	}
}

// TestMeshDMEndToEnd: A learns B's node number from B's REACH, and its radio
// heard B's node, so the hint wakes A's queue and the message goes by DM.
// The firmware's acks deliver it; B sends no app ACK at all.
func TestMeshDMEndToEnd(t *testing.T) {
	c := newFakeClock()
	jobs := new(atomic.Int64)
	kAB, kBA := randKey(t), randKey(t)
	a := newNode(t, c, jobs, kAB, kBA, 2, withRadio)
	b := newNode(t, c, jobs, kBA, kAB, 1, withRadio)
	const nodeB = 0xB0B
	a.reach.NodeDB = func(n uint32) (time.Time, int, bool) { return c.Now().Add(-time.Minute), 1, n == nodeB }
	a.mesh.deliver = func(via Arrival, frames [][]byte) { b.receiveMesh(via, frames) }
	b.mesh.deliver = func(via Arrival, frames [][]byte) { a.receiveMesh(via, frames) }
	// Until A knows B's node, B says it has no radio: nothing goes.
	now := c.Now()
	none := &pb.Reach{Seq: 1, IssuedAt: frame.Timestamp(now), ExpiresAt: frame.Timestamp(now.Add(time.Hour))}
	if err := a.reach.UpdateMesh(a.buddy, FromReach, MeshHintFromReach(none), now); err != nil {
		t.Fatal(err)
	}

	m := enqueueTo(t, a.st, a.r, c, a.buddy, kAB, 300)
	settle(t, c, jobs)
	if n := len(a.mesh.all()); n != 0 {
		t.Fatalf("%d mesh sends to a buddy without a radio", n)
	}
	c.Advance(time.Second)
	now = c.Now()
	r := &pb.Reach{Seq: 2, IssuedAt: frame.Timestamp(now), ExpiresAt: frame.Timestamp(now.Add(time.Hour)),
		Mesh: &pb.MeshHint{NodeNum: nodeB}}
	if err := a.reach.UpdateMesh(a.buddy, FromReach, MeshHintFromReach(r), now); err != nil {
		t.Fatal(err)
	}
	settle(t, c, jobs)
	for range 30 {
		c.Advance(time.Second)
		settle(t, c, jobs)
	}
	if o, _ := a.st.Outgoing(context.Background(), m.ID); o.State != store.Acked || o.SentRoute != RouteMesh {
		t.Fatalf("state %s via %q", o.State, o.SentRoute)
	}
	sends := a.mesh.data()
	if len(sends) != 1 || !sends[0].dm || sends[0].node != nodeB || len(sends[0].frames) != 2 {
		t.Fatalf("A's mesh sends %+v", sends)
	}
	b.mu.Lock()
	n := b.delivered[m.MsgID]
	b.mu.Unlock()
	if n != 1 {
		t.Fatalf("delivered %d times", n)
	}
	if n := len(b.mesh.all()) + len(b.tr.all()); n != 0 {
		t.Fatalf("B sent %d frames for a mesh DM", n)
	}
}
