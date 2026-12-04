package router

import (
	"slices"
	"time"

	"github.com/aghman/openaim/internal/frame"
	pb "github.com/aghman/openaim/internal/wirepb"
)

// Mesh reachability (design §7.1): a buddy's radio's node number, learned
// only from authenticated content (a REACH's mesh hint, my_mesh_node in a
// PRESENCE or presence beacon), never from Meshtastic's unauthenticated
// `from` field. Whether our radio heard that node recently comes from the
// radio's NodeDB, which is unauthenticated: it only decides whether the DM
// path is worth the airtime, never where frames go.

// MeshHint is one mesh reachability record for a buddy. Node 0 means the
// buddy says it has no radio. Records from one source are ordered by Seq,
// that source's own counter.
type MeshHint struct {
	Node      uint32
	Seq       uint64
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// NodeDB reports when our radio last heard node and how many hops away it
// is (−1 if unknown); ok is false if the radio doesn't know the node. The
// daemon backs it with the radio's NodeDB.
type NodeDB func(node uint32) (lastHeard time.Time, hops int, ok bool)

const (
	// DefaultHeardWindow is how recently our radio must have heard a
	// buddy's node for the mesh DM path (design §7.2 rule 2). A first
	// guess: Meshtastic nodes send NodeInfo every few hours and telemetry
	// more often; to be tuned in M2.
	DefaultHeardWindow = 2 * time.Hour
	// DefaultMeshHintTTL is how long a mesh hint from a PRESENCE lasts
	// (MeshHintFromPresence). Beacons come every ~30 minutes.
	DefaultMeshHintTTL = 24 * time.Hour
	// nodeBroadcast is Meshtastic's broadcast address, never a node.
	nodeBroadcast = 0xFFFFFFFF
)

// MeshHintFromReach is the mesh hint of a validated REACH body: its node
// number, or 0 if it has none (a REACH states all of the buddy's
// reachability, so no mesh hint means no radio), under the REACH's seq and
// lifetime.
func MeshHintFromReach(r *pb.Reach) MeshHint {
	return MeshHint{Node: r.GetMesh().GetNodeNum(), Seq: r.GetSeq(),
		IssuedAt: frame.TimeOf(r.GetIssuedAt()), ExpiresAt: frame.TimeOf(r.GetExpiresAt())}
}

// MeshHintFromPresence is the mesh hint of a PRESENCE body (my_mesh_node, 0
// for none) that arrived in a message with inner payload in, lasting ttl
// (≤ 0: DefaultMeshHintTTL) from the message's timestamp. Its seq orders
// presences as the presence tracker does, by (timestamp, inner seq), for
// inner seqs below 2^32.
func MeshHintFromPresence(p *pb.Presence, in frame.Inner, ttl time.Duration) MeshHint {
	if ttl <= 0 {
		ttl = DefaultMeshHintTTL
	}
	at := frame.TimeOf(in.Time)
	return MeshHint{Node: p.GetMyMeshNode(), Seq: uint64(in.Time)<<32 | in.Seq&0xFFFFFFFF,
		IssuedAt: at, ExpiresAt: at.Add(ttl)}
}

// UpdateMesh records a mesh hint (FromReach or FromPresence) for the buddy
// at now. It returns nil if the record was accepted, and then calls
// OnMeshChange: every accepted hint is an authenticated reachability
// update, after which the buddy's mesh sends start over (design §7.2 rule
// 5), even if the node number is the same.
func (t *ReachTable) UpdateMesh(buddyID int64, src Source, h MeshHint, now time.Time) error {
	if src != FromReach && src != FromPresence {
		return ErrBadHint
	}
	if h.Node == nodeBroadcast || !h.ExpiresAt.After(h.IssuedAt) {
		return ErrBadHint
	}
	if !h.ExpiresAt.After(now) {
		return ErrExpiredHint
	}
	t.mu.Lock()
	e := t.entry(buddyID)
	if max, ok := e.meshMaxSeq[src]; ok && h.Seq <= max {
		t.mu.Unlock()
		return ErrStaleHint
	}
	e.meshMaxSeq[src] = h.Seq
	old, had := e.mesh[src]
	e.mesh[src] = h
	if had && old.Node != h.Node && !e.namesNode(old.Node) {
		t.unindexLocked(old.Node, buddyID)
	}
	if h.Node != 0 {
		ids := t.byNode[h.Node]
		if ids == nil {
			ids = map[int64]struct{}{}
			t.byNode[h.Node] = ids
		}
		ids[buddyID] = struct{}{}
	}
	t.learned++
	e.meshLearned[src] = t.learned
	t.mu.Unlock()
	if t.OnMeshChange != nil {
		t.OnMeshChange(buddyID)
	}
	return nil
}

// MeshRoute returns the buddy's mesh reachability at now, from its newest
// unexpired mesh hint (of two issued in the same second, the one accepted
// last) and the NodeDB.
func (t *ReachTable) MeshRoute(buddyID int64, now time.Time) MeshDest {
	t.mu.Lock()
	var h MeshHint
	found := false
	if e := t.buddies[buddyID]; e != nil {
		h, found = e.meshHint(now)
	}
	t.mu.Unlock()
	switch {
	case !found:
		return MeshDest{State: MeshUnknown, Hops: -1}
	case h.Node == 0:
		return MeshDest{State: MeshNoRadio, Hops: -1}
	}
	d := MeshDest{State: MeshNotHeard, Node: h.Node, Hops: -1}
	if t.NodeDB == nil {
		return d
	}
	last, hops, ok := t.NodeDB(h.Node)
	if ok && t.heard(last, now) {
		d.State = MeshHeard
		if hops >= 0 {
			d.Hops = hops
		}
	}
	return d
}

// heard reports whether a node last heard at last counts as heard at now:
// within HeardWindow.
func (t *ReachTable) heard(last, now time.Time) bool {
	w := t.HeardWindow
	if w <= 0 {
		w = DefaultHeardWindow
	}
	return !last.IsZero() && now.Sub(last) <= w
}

// NodeHeard reports that our radio's NodeDB moved node's last-heard time
// from prev (zero: never heard) to last. If that makes the node heard at
// now (within HeardWindow) when it wasn't before, it returns the buddies
// whose current mesh hint names the node: their mesh route went from
// MeshNotHeard to MeshHeard, so the mesh sends that waited for it can go
// (call Router.MeshRouteChanged for each). Otherwise, as for nearly every
// packet the radio hears, it returns nil without taking the table's lock.
//
// The NodeDB is unauthenticated: a radio claiming a buddy's node number
// can wake that buddy's queue at most once per quiet spell of HeardWindow,
// and the frames still go only to the node from the authenticated hint.
func (t *ReachTable) NodeHeard(node uint32, prev, last, now time.Time) []int64 {
	if node == 0 || node == nodeBroadcast || t.heard(prev, now) || !t.heard(last, now) {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var ids []int64
	for id := range t.byNode[node] {
		e := t.buddies[id]
		if e == nil {
			t.unindexLocked(node, id)
			continue
		}
		if h, ok := e.meshHint(now); ok && h.Node == node {
			ids = append(ids, id)
		} else if !e.namesNode(node) { // its hints for the node expired, or changed
			t.unindexLocked(node, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// namesNode reports whether one of the mesh hints e holds names node (an
// older one still unexpired may become current when the newer expires).
func (e *reachEntry) namesNode(node uint32) bool {
	for _, h := range e.mesh {
		if h.Node == node {
			return true
		}
	}
	return false
}

// unindexLocked drops buddyID from byNode's entry for node. t.mu must be
// held.
func (t *ReachTable) unindexLocked(node uint32, buddyID int64) {
	if ids := t.byNode[node]; ids != nil {
		delete(ids, buddyID)
		if len(ids) == 0 {
			delete(t.byNode, node)
		}
	}
}

func (e *reachEntry) meshHint(now time.Time) (MeshHint, bool) {
	var best MeshHint
	var bestLearned uint64
	found := false
	for _, src := range []Source{FromReach, FromPresence} {
		h, ok := e.mesh[src]
		if !ok {
			continue
		}
		if !h.ExpiresAt.After(now) {
			delete(e.mesh, src) // meshMaxSeq stays, so it can't be replayed
			continue
		}
		l := e.meshLearned[src]
		if !found || h.IssuedAt.After(best.IssuedAt) || h.IssuedAt.Equal(best.IssuedAt) && l > bestLearned {
			best, bestLearned, found = h, l, true
		}
	}
	return best, found
}
