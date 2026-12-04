package router

import (
	"container/list"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/aghman/openaim/internal/body"
	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/store"
	pb "github.com/aghman/openaim/internal/wirepb"
)

// Received handles a DATA frame from the buddy that frame.Receiver.Accept
// accepted, which arrived via the given route. Call it for every Partial,
// Delivered or Duplicate result, after a delivered message has been stored.
// Only buddies' frames get here: the keyring holds no tags of strangers or
// blocked buddies, so they are never acked (design §7.5).
//
//   - A delivered ACK message is applied (HandleAck) and never acked.
//   - A delivered message with the ack-requested flag, and any partial or
//     duplicate fragment, schedules an ACK entry {msg_id, have}. Duplicates
//     of messages known not to want an ACK are not acked.
//   - The ACK goes back the way the frame came (design §8.8): over IP for
//     ViaIP; by mesh broadcast for ViaMeshBroadcast, but on IP only for
//     content types we don't know (design §7.5); not at all for ViaMeshDM,
//     which the firmware acked. A partial message's type is unknown until
//     it is joined, so partials that came by broadcast are acked by
//     broadcast: selective repeat needs their bitmap. (The mesh ACK waits
//     MeshTiming.AckDelay, so a message's partial entry is usually still
//     pending, and is withdrawn, when it turns out to be of an unknown type.)
func (r *Router) Received(ctx context.Context, buddyID int64, res frame.Result, via Arrival) {
	id := res.Header.MsgID
	key := ackKey{buddyID, id}
	switch res.Status {
	case frame.Delivered:
		if res.Message == nil {
			return
		}
		in := res.Message.Inner
		if in.Type == frame.Ack {
			r.noAck.add(key)
			m, err := body.Unmarshal(frame.Ack, in.Body)
			if err != nil {
				r.n.badAcks.Add(1)
				r.log.Debug("router: bad ACK body", "buddy", buddyID, "err", err)
				return
			}
			if _, _, err := r.HandleAck(ctx, buddyID, m.(*pb.Ack)); err != nil && ctx.Err() == nil {
				r.log.Error("router: applying an ACK", "buddy", buddyID, "err", err)
			}
			return
		}
		if in.Flags&frame.FlagAckRequested == 0 {
			r.noAck.add(key)
			return
		}
		if !meshAckable(in.Type) {
			r.ipOnlyAck.add(key)
			// Its partials may have queued a mesh entry before the type
			// was known; take it back if it hasn't gone yet.
			r.unqueueMeshAck(buddyID, id)
		}
	case frame.Partial, frame.Duplicate:
		// A partial message's type is unknown until fragment 0 is joined
		// with the rest; acking it costs at most an ignored ACK entry.
		if r.noAck.has(key) {
			return
		}
	default:
		return
	}
	switch {
	case via == ViaMeshDM:
		// The firmware's want_ack told the sender's radio: no app ACK on
		// the mesh.
	case via == ViaMeshBroadcast && !r.ipOnlyAck.has(key):
		r.queueAck(buddyID, id, res.Have, true)
	default:
		r.queueAck(buddyID, id, res.Have, false)
	}
}

// HandleAck applies an ACK body from the buddy: each entry's bitmap is
// merged into our message with that msg_id. Entries for messages we never
// sent the buddy are ignored and counted. It reports how many entries
// matched and how many didn't.
func (r *Router) HandleAck(ctx context.Context, buddyID int64, ack *pb.Ack) (applied, unknown int, err error) {
	r.ackMu.Lock()
	defer r.ackMu.Unlock()
	kick := false
	defer func() {
		if kick {
			// A window slot may be free, or a mesh broadcast's missing
			// fragments can go now.
			r.Kick(buddyID)
		}
	}()
	for _, e := range ack.GetEntries() {
		r.n.ackEntriesIn.Add(1)
		var id frame.MsgID
		if len(e.GetMsgId()) != len(id) || e.GetHave() == 0 || e.GetHave() >= 1<<16 {
			r.n.badAcks.Add(1)
			continue
		}
		copy(id[:], e.GetMsgId())
		o, changed, err := r.mergeAckLocked(ctx, buddyID, id, uint16(e.GetHave()))
		if err != nil {
			return applied, unknown, err
		}
		if o == nil {
			unknown++
			r.n.unknownAcks.Add(1)
			continue
		}
		applied++
		if changed {
			kick = true
		}
	}
	return applied, unknown, nil
}

// mergeAckLocked merges the fragment bitmap have into the buddy's message
// id and emits the change, if any. It returns the updated entry (nil if we
// never sent the buddy such a message) and whether it changed. Call it with
// ackMu held.
func (r *Router) mergeAckLocked(ctx context.Context, buddyID int64, id frame.MsgID, have uint16) (*store.Outgoing, bool, error) {
	prev, err := r.cfg.Store.OutgoingByMsgID(ctx, buddyID, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	} else if err != nil {
		return nil, false, err
	}
	o, err := r.cfg.Store.Ack(ctx, buddyID, id, have)
	if err != nil {
		return nil, false, err
	}
	if o.AckedMask == prev.AckedMask && o.State == prev.State {
		return o, false, nil
	}
	r.emit(eventOf(o, stateOf(o), prev.FragCount))
	return o, true, nil
}

// ackQueue is a buddy's pending ACK entries for one route.
type ackQueue struct {
	entries []*pb.AckEntry
	idx     map[frame.MsgID]int
	queued  bool  // an ACK job is queued
	timer   Timer // sends the entries when it fires
	first   time.Time
}

func newAckQueue() ackQueue { return ackQueue{idx: map[frame.MsgID]int{}} }

func (q *ackQueue) stopTimer() {
	if q.timer != nil {
		q.timer.Stop()
		q.timer = nil
	}
}

func (q *ackQueue) clear() {
	q.stopTimer()
	q.entries, q.idx, q.first = nil, map[frame.MsgID]int{}, time.Time{}
}

// add merges {id, have} into the queue. It reports whether the queue
// changed, and fits false if a new entry didn't fit (MaxPendingAcks).
func (q *ackQueue) add(id frame.MsgID, have uint16) (changed, fits bool) {
	if i, ok := q.idx[id]; ok {
		old := q.entries[i].Have
		q.entries[i].Have |= uint32(have)
		return q.entries[i].Have != old, true
	}
	if len(q.entries) >= MaxPendingAcks {
		return false, false
	}
	q.idx[id] = len(q.entries)
	q.entries = append(q.entries, &pb.AckEntry{MsgId: id[:], Have: uint32(have)})
	return true, true
}

// remove drops id's entry, if any.
func (q *ackQueue) remove(id frame.MsgID) {
	i, ok := q.idx[id]
	if !ok {
		return
	}
	q.entries = slices.Delete(q.entries, i, i+1)
	clear(q.idx)
	for j, e := range q.entries {
		q.idx[frame.MsgID(e.GetMsgId())] = j
	}
	if len(q.entries) == 0 {
		q.stopTimer()
		q.first = time.Time{}
	}
}

// unqueueMeshAck drops the buddy's pending mesh ACK entry for id.
func (r *Router) unqueueMeshAck(buddyID int64, id frame.MsgID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if st := r.buddies[buddyID]; st != nil {
		st.meshAcks.remove(id)
	}
}

// take removes and returns up to n entries, oldest first.
func (q *ackQueue) take(n int) []*pb.AckEntry {
	n = min(n, len(q.entries))
	if n == 0 {
		return nil
	}
	out := q.entries[:n:n]
	q.entries = append([]*pb.AckEntry(nil), q.entries[n:]...)
	clear(q.idx)
	for i, e := range q.entries {
		q.idx[frame.MsgID(e.GetMsgId())] = i
	}
	if len(q.entries) == 0 {
		q.first = time.Time{}
	}
	return out
}

func (st *bstate) ackQueue(mesh bool) *ackQueue {
	if mesh {
		return &st.meshAcks
	}
	return &st.ipAcks
}

// queueAck adds {msg_id, have} to the buddy's next ACK for the route,
// merging bitmaps for the same message. An ACK over IP goes out after
// AckDelay, or at once when it is full. One by mesh broadcast goes out once
// no entry has changed for MeshTiming.AckDelay (a message's fragments come
// seconds apart), at most 4 AckDelays after its first entry, or at once
// when it has MaxMeshAckEntries.
func (r *Router) queueAck(buddyID int64, id frame.MsgID, have uint16, mesh bool) {
	if have == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	st := r.state(buddyID)
	changed, fits := st.ackQueue(mesh).add(id, have)
	switch {
	case !fits:
		r.n.ackEntriesDropped.Add(1)
	case changed && mesh:
		r.armMeshAcksLocked(buddyID, st, true)
	case changed:
		r.armAcksLocked(buddyID, st)
	}
}

// armAcksLocked schedules the buddy's IP ACK: at once if a full one is
// waiting, else after AckDelay.
func (r *Router) armAcksLocked(id int64, st *bstate) {
	q := &st.ipAcks
	switch {
	case len(q.entries) >= body.MaxAckEntries:
		q.stopTimer()
		r.enqueueAcksLocked(id, st, false)
	case len(q.entries) > 0 && q.timer == nil && !q.queued:
		q.timer = r.clock.AfterFunc(r.cfg.AckDelay, func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.closed {
				return
			}
			st := r.state(id)
			st.ipAcks.timer = nil
			r.enqueueAcksLocked(id, st, false)
		})
	}
}

// armMeshAcksLocked schedules the buddy's mesh ACK: at once if a full one
// is waiting, else MeshTiming.AckDelay after the latest change (restart:
// an entry changed), capped at 4 AckDelays after the first entry.
func (r *Router) armMeshAcksLocked(id int64, st *bstate, restart bool) {
	q := &st.meshAcks
	switch {
	case len(q.entries) >= MaxMeshAckEntries:
		q.stopTimer()
		r.enqueueAcksLocked(id, st, true)
	case len(q.entries) > 0 && !q.queued && (restart || q.timer == nil):
		now := r.clock.Now()
		if q.first.IsZero() {
			q.first = now
		}
		delay := r.cfg.MeshTiming.AckDelay
		d := min(delay, max(q.first.Add(4*delay).Sub(now), 0))
		q.stopTimer()
		var t Timer
		t = r.clock.AfterFunc(d, func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.closed {
				return
			}
			st := r.state(id)
			if st.meshAcks.timer != t {
				return // replaced, or the entries went meanwhile
			}
			st.meshAcks.timer = nil
			r.enqueueAcksLocked(id, st, true)
		})
		q.timer = t
	}
}

func (r *Router) enqueueAcksLocked(id int64, st *bstate, mesh bool) {
	q := st.ackQueue(mesh)
	if q.queued || len(q.entries) == 0 {
		return
	}
	q.queued = true
	r.cfg.jobs.Add(1)
	r.queue = append(r.queue, job{buddy: id, acks: true, mesh: mesh})
	r.cond.Signal()
}

// TakeAcks removes and returns up to max (≤ 32) of the buddy's pending IP
// ACK entries, for a sender that can carry them in another message
// (piggyback). Entries taken are no longer sent by the router.
func (r *Router) TakeAcks(buddyID int64, max int) []*pb.AckEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.buddies[buddyID]
	if st == nil {
		return nil
	}
	return st.ipAcks.take(min(max, body.MaxAckEntries))
}

// sendAcks seals and sends one ACK message of the buddy's pending entries
// for the route, best effort: on any failure the entries are dropped, and
// the buddy's retry gets a fresh ACK when its duplicate arrives. Over IP an
// ACK carries up to 32 entries; by mesh broadcast up to MaxMeshAckEntries,
// sealed in the mesh layout as one frame.
func (r *Router) sendAcks(buddyID int64, mesh bool, l *lease) {
	maxEntries := body.MaxAckEntries
	if mesh {
		maxEntries = MaxMeshAckEntries
	}
	r.mu.Lock()
	st := r.state(buddyID)
	q := st.ackQueue(mesh)
	q.queued = false
	entries := q.take(maxEntries)
	q.stopTimer()  // the entries it was for are going now
	if !r.closed { // entries that came meanwhile
		if mesh {
			r.armMeshAcksLocked(buddyID, st, false)
		} else {
			r.armAcksLocked(buddyID, st)
		}
	}
	r.mu.Unlock()
	if len(entries) == 0 {
		return
	}
	drop := func(counter interface{ Add(uint64) uint64 }) {
		counter.Add(1)
		r.n.ackEntriesDropped.Add(uint64(len(entries)))
	}
	ctx := r.ctx
	var route Route
	layout := frame.LayoutIP
	if mesh {
		if r.cfg.Mesh == nil || !r.cfg.Mesh.Available() {
			drop(&r.n.ackNoRoute)
			return
		}
		layout = frame.LayoutMesh
	} else {
		var ok bool
		if route, ok = r.cfg.Reach.IPRoute(buddyID, r.clock.Now()); !ok {
			drop(&r.n.ackNoRoute)
			return
		}
	}
	ct, b, err := body.Marshal(&pb.Ack{Entries: entries})
	if err != nil {
		r.log.Error("router: encoding an ACK", "err", err)
		drop(&r.n.ackSendFailures)
		return
	}
	frames, err := r.cfg.Seal(ctx, buddyID, layout, ct, b)
	if err != nil {
		if ctx.Err() == nil {
			r.log.Error("router: sealing an ACK", "buddy", buddyID, "err", err)
		}
		drop(&r.n.ackSendFailures)
		return
	}
	if mesh {
		if len(frames) != 1 {
			r.log.Error("router: a mesh ACK must be one frame", "buddy", buddyID, "frames", len(frames))
			drop(&r.n.ackSendFailures)
			return
		}
		err = r.meshCall(ctx, l, r.cfg.MeshTiming.BroadcastSendTimeout(1), func(c context.Context) error {
			return r.cfg.Mesh.Broadcast(withMeshTraffic(c, MeshAck), frames)
		})
	} else {
		err = r.transportSend(ctx, l, route, frames)
	}
	if err != nil {
		r.log.Debug("router: ACK send failed", "buddy", buddyID, "mesh", mesh, "err", err)
		drop(&r.n.ackSendFailures)
		return
	}
	r.n.acksSent.Add(1)
	r.n.ackEntriesSent.Add(uint64(len(entries)))
	if mesh {
		r.n.meshAcksSent.Add(1)
		r.n.meshFramesSent.Add(1)
	}
}

type ackKey struct {
	buddy int64
	id    frame.MsgID
}

// lru is a bounded set of ackKeys, evicting the least recently added.
type lru struct {
	mu  sync.Mutex
	max int
	l   *list.List
	m   map[ackKey]*list.Element
}

func newLRU(max int) *lru {
	return &lru{max: max, l: list.New(), m: map[ackKey]*list.Element{}}
}

func (c *lru) add(k ackKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[k]; ok {
		c.l.MoveToFront(e)
		return
	}
	c.m[k] = c.l.PushFront(k)
	if c.l.Len() > c.max {
		old := c.l.Back()
		c.l.Remove(old)
		delete(c.m, old.Value.(ackKey))
	}
}

func (c *lru) has(k ackKey) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.m[k]
	return ok
}
