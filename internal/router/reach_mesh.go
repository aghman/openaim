package router

import (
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
	e.mesh[src] = h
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
	w := t.HeardWindow
	if w <= 0 {
		w = DefaultHeardWindow
	}
	if ok && !last.IsZero() && now.Sub(last) <= w {
		d.State = MeshHeard
		if hops >= 0 {
			d.Hops = hops
		}
	}
	return d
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
