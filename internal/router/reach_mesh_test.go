package router

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/aghman/openaim/internal/frame"
	pb "github.com/aghman/openaim/internal/wirepb"
)

// nodeDB is a fake radio NodeDB.
type nodeDB map[uint32]struct {
	at   time.Time
	hops int
}

func (d nodeDB) lookup(node uint32) (time.Time, int, bool) {
	e, ok := d[node]
	return e.at, e.hops, ok
}

func TestReachTableMesh(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	var ip, mesh changeLog
	db := nodeDB{}
	tb := NewReachTable()
	tb.OnChange, tb.OnMeshChange = ip.add, mesh.add
	tb.NodeDB = db.lookup
	hint := func(node uint32, seq uint64, issued, ttl time.Duration) MeshHint {
		return MeshHint{Node: node, Seq: seq, IssuedAt: now.Add(issued), ExpiresAt: now.Add(issued + ttl)}
	}
	route := func() MeshDest { return tb.MeshRoute(1, now) }

	if d := route(); d.State != MeshUnknown {
		t.Fatalf("unknown buddy: %+v", d)
	}
	if err := tb.UpdateMesh(1, FromReach, hint(0xB0, 5, -time.Minute, time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if got := mesh.take(); !slices.Equal(got, []int64{1}) || len(ip.take()) != 0 {
		t.Fatalf("OnMeshChange %v", got)
	}
	// Known but never heard by our radio: no DM path.
	if d := route(); d.State != MeshNotHeard || d.Node != 0xB0 || d.Hops != -1 {
		t.Fatalf("not heard: %+v", d)
	}
	// Heard within the window: the DM path, with the NodeDB's hops.
	db[0xB0] = struct {
		at   time.Time
		hops int
	}{now.Add(-DefaultHeardWindow + time.Second), 2}
	if d := route(); d.State != MeshHeard || d.Node != 0xB0 || d.Hops != 2 {
		t.Fatalf("heard: %+v", d)
	}
	// Heard too long ago.
	db[0xB0] = struct {
		at   time.Time
		hops int
	}{now.Add(-DefaultHeardWindow - time.Second), 2}
	if d := route(); d.State != MeshNotHeard {
		t.Fatalf("heard long ago: %+v", d)
	}
	tb.HeardWindow = 3 * time.Hour
	if d := route(); d.State != MeshHeard {
		t.Fatalf("with a longer window: %+v", d)
	}

	// Lower and equal seqs are ignored, even if issued later; nothing
	// changes and nobody is told.
	for _, seq := range []uint64{4, 5} {
		if err := tb.UpdateMesh(1, FromReach, hint(0xEE, seq, 0, time.Hour), now); !errors.Is(err, ErrStaleHint) {
			t.Fatalf("seq %d: %v", seq, err)
		}
	}
	if d := route(); d.Node != 0xB0 || len(mesh.take()) != 0 {
		t.Fatalf("a stale hint took effect: %+v", d)
	}
	// Mesh seqs are apart from IP seqs: one REACH carries both.
	if err := tb.Update(1, FromReach, IPHint{Peer: peer.ID("p"), Seq: 6, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}, now); err != nil {
		t.Fatal(err)
	}
	if err := tb.UpdateMesh(1, FromReach, hint(0xB1, 6, 0, time.Hour), now); err != nil {
		t.Fatalf("mesh hint under the REACH's seq: %v", err)
	}
	if d := route(); d.Node != 0xB1 {
		t.Fatalf("route %+v", d)
	}

	// Malformed and expired hints.
	for _, tc := range []struct {
		src  Source
		h    MeshHint
		want error
	}{
		{FromSession, hint(1, 100, 0, time.Hour), ErrBadHint},
		{FromRendezvous, hint(1, 100, 0, time.Hour), ErrBadHint},
		{FromReach, hint(0xFFFFFFFF, 100, 0, time.Hour), ErrBadHint},
		{FromReach, hint(1, 100, 0, 0), ErrBadHint},
		{FromReach, hint(1, 100, -2*time.Hour, time.Hour), ErrExpiredHint},
	} {
		if err := tb.UpdateMesh(1, tc.src, tc.h, now); !errors.Is(err, tc.want) {
			t.Fatalf("%v %+v: %v, want %v", tc.src, tc.h, err, tc.want)
		}
	}

	// The newest hint across sources wins: a later presence says node 0,
	// the buddy has no radio now.
	if err := tb.UpdateMesh(1, FromPresence, hint(0, 1, time.Minute, time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if d := route(); d.State != MeshNoRadio {
		t.Fatalf("after node 0: %+v", d)
	}
	// Issued in the same second: the one accepted last wins.
	if err := tb.UpdateMesh(1, FromReach, hint(0xB2, 7, time.Minute, time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if d := route(); d.Node != 0xB2 {
		t.Fatalf("tie: %+v", d)
	}

	// Expired hints are forgotten, but their seqs stay: replays are stale.
	later := now.Add(2 * time.Hour)
	if d := tb.MeshRoute(1, later); d.State != MeshUnknown {
		t.Fatalf("after expiry: %+v", d)
	}
	if err := tb.UpdateMesh(1, FromReach, MeshHint{Node: 0xB2, Seq: 7, IssuedAt: later, ExpiresAt: later.Add(time.Hour)}, later); !errors.Is(err, ErrStaleHint) {
		t.Fatalf("replay after expiry: %v", err)
	}

	tb.Forget(1)
	if d := route(); d.State != MeshUnknown {
		t.Fatalf("after Forget: %+v", d)
	}
}

// Without a NodeDB no node counts as heard.
func TestReachTableMeshNoNodeDB(t *testing.T) {
	now := time.Now()
	tb := NewReachTable()
	if err := tb.UpdateMesh(1, FromPresence, MeshHint{Node: 5, Seq: 1, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}, now); err != nil {
		t.Fatal(err)
	}
	if d := tb.MeshRoute(1, now); d.State != MeshNotHeard || d.Node != 5 {
		t.Fatalf("%+v", d)
	}
}

// NodeHeard names the buddies whose mesh hint is a node that just became
// heard, only on that transition, and follows hints that change, expire or
// are forgotten.
func TestReachTableNodeHeard(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	tb := NewReachTable()
	w := 10 * time.Minute
	tb.HeardWindow = w
	hint := func(node uint32, seq uint64, ttl time.Duration) MeshHint {
		return MeshHint{Node: node, Seq: seq, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(ttl)}
	}
	for _, u := range []struct {
		id   int64
		src  Source
		node uint32
		ttl  time.Duration
	}{{1, FromReach, 0xB0, time.Hour}, {2, FromPresence, 0xB0, time.Hour}, {3, FromReach, 0xC0, time.Hour}, {4, FromReach, 0, time.Hour}} {
		if err := tb.UpdateMesh(u.id, u.src, hint(u.node, 1, u.ttl), now); err != nil {
			t.Fatal(err)
		}
	}
	long := now.Add(-2 * w)
	for _, c := range []struct {
		what       string
		node       uint32
		prev, last time.Time
		want       []int64
	}{
		{"never heard, now heard", 0xB0, time.Time{}, now, []int64{1, 2}},
		{"heard long ago, now heard", 0xB0, long, now.Add(-time.Second), []int64{1, 2}},
		{"heard recently: no transition", 0xB0, now.Add(-w + time.Second), now, nil},
		{"still not heard", 0xB0, time.Time{}, long, nil},
		{"another buddy's node", 0xC0, time.Time{}, now, []int64{3}},
		{"nobody's node", 0xD0, time.Time{}, now, nil},
		{"no radio is no node", 0, time.Time{}, now, nil},
	} {
		if got := tb.NodeHeard(c.node, c.prev, c.last, now); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}

	// Buddy 1 moves to another node; buddy 2 is forgotten; buddy 3's hint
	// expires.
	if err := tb.UpdateMesh(1, FromReach, hint(0xE0, 2, time.Hour), now); err != nil {
		t.Fatal(err)
	}
	tb.Forget(2)
	if got := tb.NodeHeard(0xB0, time.Time{}, now, now); got != nil {
		t.Errorf("old node: %v", got)
	}
	if got := tb.NodeHeard(0xE0, time.Time{}, now, now); !slices.Equal(got, []int64{1}) {
		t.Errorf("new node: %v", got)
	}
	later := now.Add(2 * time.Hour)
	if got := tb.NodeHeard(0xC0, time.Time{}, later, later); got != nil {
		t.Errorf("expired hint: %v", got)
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if _, ok := tb.byNode[0xB0]; ok {
		t.Errorf("index keeps the old node: %v", tb.byNode)
	}
	if _, ok := tb.byNode[0xC0]; ok {
		t.Errorf("index keeps the expired hint: %v", tb.byNode)
	}
	if _, ok := tb.byNode[0]; ok {
		t.Errorf("index has node 0: %v", tb.byNode)
	}
}

func TestMeshHintConversions(t *testing.T) {
	r := &pb.Reach{Seq: 9, IssuedAt: 1000, ExpiresAt: 2000, Mesh: &pb.MeshHint{NodeNum: 0xABCD}}
	h := MeshHintFromReach(r)
	if h.Node != 0xABCD || h.Seq != 9 || !h.IssuedAt.Equal(frame.TimeOf(1000)) || !h.ExpiresAt.Equal(frame.TimeOf(2000)) {
		t.Fatalf("from REACH: %+v", h)
	}
	if h := MeshHintFromReach(&pb.Reach{Seq: 10, IssuedAt: 1000, ExpiresAt: 2000}); h.Node != 0 {
		t.Fatalf("REACH without a mesh hint: %+v", h)
	}

	p := &pb.Presence{MyMeshNode: 0x1234}
	a := MeshHintFromPresence(p, frame.Inner{Time: 500, Seq: 3}, 0)
	if a.Node != 0x1234 || !a.IssuedAt.Equal(frame.TimeOf(500)) || a.ExpiresAt.Sub(a.IssuedAt) != DefaultMeshHintTTL {
		t.Fatalf("from PRESENCE: %+v", a)
	}
	// Ordered by (timestamp, seq), like the presence tracker.
	b := MeshHintFromPresence(p, frame.Inner{Time: 500, Seq: 4}, time.Hour)
	c := MeshHintFromPresence(p, frame.Inner{Time: 501, Seq: 0}, time.Hour)
	if !(a.Seq < b.Seq && b.Seq < c.Seq) {
		t.Fatalf("seqs %d %d %d", a.Seq, b.Seq, c.Seq)
	}
}
