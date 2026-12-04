package router

import (
	"context"
	"time"

	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/store"
)

// Mesh routes: design §6.2, §7.2 rules 2 and 5, §8.8. docs/routing.md has
// the policy in prose, with the choices the design leaves open.

// MeshSender sends frames over the Meshtastic radio. The daemon adapts the
// mesh transport to it; nil in Config means no radio.
type MeshSender interface {
	// SendDM sends frames as DMs to node with the firmware's want_ack, and
	// returns once each frame has been acknowledged by the destination
	// radio or given up on by the firmware. acked[i] reports whether frame
	// i was acknowledged. An error may come with a partial acked (nil means
	// none was).
	SendDM(ctx context.Context, node uint32, frames [][]byte) (acked []bool, err error)
	// Broadcast sends frames on the OpenAIM channel without want_ack. nil
	// means they were handed to the radio, not that anyone heard them.
	Broadcast(ctx context.Context, frames [][]byte) error
	// Available reports whether a radio is connected.
	Available() bool
}

// MeshTraffic says what a MeshSender call carries, for a sender that paces
// the radio by priority (the airtime governor, design §6.2: IM > ack >
// presence). The frames are sealed, so the sender can't tell by itself;
// the router puts it in the call's context (MeshTrafficOf).
type MeshTraffic uint8

const (
	// MeshMessage: an outbox message's frames (an IM, a BUDDY_ACCEPT, ...).
	MeshMessage MeshTraffic = iota
	// MeshAck: an ACK message sent by mesh broadcast.
	MeshAck
)

func (t MeshTraffic) String() string {
	if t == MeshAck {
		return "ack"
	}
	return "message"
}

type meshTrafficKey struct{}

func withMeshTraffic(ctx context.Context, t MeshTraffic) context.Context {
	return context.WithValue(ctx, meshTrafficKey{}, t)
}

// MeshTrafficOf is what the MeshSender call made with ctx carries:
// MeshMessage unless the router said otherwise.
func MeshTrafficOf(ctx context.Context) MeshTraffic {
	t, _ := ctx.Value(meshTrafficKey{}).(MeshTraffic)
	return t
}

// MeshState is what is known of a buddy's mesh reachability.
type MeshState uint8

const (
	// MeshUnknown: no unexpired mesh hint, so the buddy's node number is
	// unknown. The broadcast path is the fallback (design §6.2).
	MeshUnknown MeshState = iota
	// MeshNoRadio: the buddy's latest hint says it has no radio (node 0).
	MeshNoRadio
	// MeshNotHeard: the node number is known, but our radio hasn't heard
	// that node recently.
	MeshNotHeard
	// MeshHeard: the node number is known and our radio heard it
	// recently: the DM path (design §7.2 rule 2).
	MeshHeard
)

func (s MeshState) String() string {
	switch s {
	case MeshUnknown:
		return "unknown"
	case MeshNoRadio:
		return "no-radio"
	case MeshNotHeard:
		return "not-heard"
	case MeshHeard:
		return "heard"
	}
	return "invalid"
}

// MeshDest is a buddy's mesh reachability (Reachability.MeshRoute).
type MeshDest struct {
	State MeshState
	// Node is the buddy's radio's node number, from authenticated content
	// only; set in MeshNotHeard and MeshHeard.
	Node uint32
	// Hops is how many hops away our radio's NodeDB puts the node, for
	// timeouts; −1 if unknown.
	Hops int
}

// Arrival is how a frame reached us, which decides how it is acked
// (design §8.8, one ACK layer per route).
type Arrival uint8

const (
	// ViaIP: over an /openaim/msg/1 session. Acked by an app ACK over IP.
	ViaIP Arrival = iota
	// ViaMeshDM: a Meshtastic DM to our node. The firmware's want_ack
	// already told the sender's radio; no app ACK.
	ViaMeshDM
	// ViaMeshBroadcast: a broadcast on the OpenAIM channel. Acked by an app
	// ACK sent by mesh broadcast, for known content types; others are acked
	// on IP only (design §7.5).
	ViaMeshBroadcast
)

func (a Arrival) String() string {
	switch a {
	case ViaIP:
		return "ip"
	case ViaMeshDM:
		return "mesh-dm"
	case ViaMeshBroadcast:
		return "mesh-broadcast"
	}
	return "invalid"
}

// Mesh delivery limits (design §8.8).
const (
	// MaxDMAttempts is how often a message is sent by mesh DM in one round:
	// the first send and, after a firmware failure and a long backoff, one
	// retry.
	MaxDMAttempts = 2
	// MaxBroadcastAttempts is how often a message is sent by mesh
	// broadcast in one round, each time only the fragments not yet acked.
	MaxBroadcastAttempts = 3
	// MaxMeshAckEntries is how many entries an ACK sent by mesh broadcast
	// carries, so that it fits one mesh fragment (8 entries are 128 B of
	// the 159 B a one-fragment message holds; spec/wire.md §6.1).
	MaxMeshAckEntries = 8
)

// MeshTiming scales mesh timeouts with the modem preset (through
// FrameAirtime) and the hop count. The defaults are first guesses from
// design §6.2 (a 200 B frame is ~2 s of airtime on LongFast; hop limit 3),
// to be tuned from the M0/M2 radio measurements (openaim-2zy.2,
// openaim-aj2.3). Zero values mean the defaults.
type MeshTiming struct {
	// FrameAirtime is one canonical 200 B frame's time on air at the
	// radio's modem preset (DefaultFrameAirtime, LongFast).
	FrameAirtime time.Duration
	// Slack is added to timeouts for radio queues, the firmware and the
	// daemons (DefaultMeshSlack).
	Slack time.Duration
	// DefaultHops is the hop count used when the NodeDB doesn't give one,
	// and for broadcasts (DefaultMeshHops: Meshtastic's default hop limit).
	DefaultHops int
	// AckDelay is how long a receiver collects ACK entries for frames that
	// came by broadcast before it broadcasts the ACK; each new fragment
	// restarts the wait, up to 4 AckDelays after the first. The default is
	// 3 FrameAirtimes, so a message's fragments sent back to back are
	// acked together.
	AckDelay time.Duration
	// DMRetryFactor scales the backoff before the one retry after a mesh
	// DM fails (DefaultDMRetryFactor; see DMRetryBackoff).
	DMRetryFactor int
}

// MeshTiming defaults.
const (
	DefaultFrameAirtime  = 2 * time.Second
	DefaultMeshSlack     = 10 * time.Second
	DefaultMeshHops      = 3
	DefaultDMRetryFactor = 15
)

func (t MeshTiming) withDefaults() MeshTiming {
	if t.FrameAirtime <= 0 {
		t.FrameAirtime = DefaultFrameAirtime
	}
	if t.Slack <= 0 {
		t.Slack = DefaultMeshSlack
	}
	if t.DefaultHops <= 0 {
		t.DefaultHops = DefaultMeshHops
	}
	if t.AckDelay <= 0 {
		t.AckDelay = 3 * t.FrameAirtime
	}
	if t.DMRetryFactor <= 0 {
		t.DMRetryFactor = DefaultDMRetryFactor
	}
	return t
}

// legs is a hop count as transmissions along the path (hops + 1), within
// Meshtastic's 0–7 hop limit.
func legs(hops int) time.Duration { return time.Duration(min(max(hops, 0), 7) + 1) }

// BroadcastAckTimeout is how long after broadcasting n frames to a buddy
// hops away the sender waits for the app ACK before sending the missing
// fragments again: the frames and the ACK on air along every leg, twice
// over for rebroadcast contention, plus the receiver's AckDelay and Slack.
// With the defaults: 1 frame, 3 hops 48 s; 4 frames, 3 hops 96 s.
func (t MeshTiming) BroadcastAckTimeout(n, hops int) time.Duration {
	t = t.withDefaults()
	return t.Slack + t.AckDelay + t.FrameAirtime*2*time.Duration(n+1)*legs(hops)
}

// DMRetryBackoff is the long wait after a mesh DM of n frames to a node
// hops away fails before the one retry (design §8.8): DMRetryFactor times
// the frames' airtime along the path. With the defaults: 1 frame, 0 hops
// 60 s; 4 frames, 3 hops 10 min.
func (t MeshTiming) DMRetryBackoff(n, hops int) time.Duration {
	t = t.withDefaults()
	return t.FrameAirtime * time.Duration(t.DMRetryFactor) * time.Duration(n+1) * legs(hops)
}

// DMSendTimeout bounds one MeshSender.SendDM of n frames to a node hops
// away, the firmware's own retransmissions included.
func (t MeshTiming) DMSendTimeout(n, hops int) time.Duration {
	t = t.withDefaults()
	return t.Slack + t.FrameAirtime*8*time.Duration(n)*legs(hops)
}

// BroadcastSendTimeout bounds one MeshSender.Broadcast of n frames.
func (t MeshTiming) BroadcastSendTimeout(n int) time.Duration {
	t = t.withDefaults()
	return t.Slack + t.FrameAirtime*2*time.Duration(n)
}

// WaitReason says why a queued message isn't being sent although the buddy
// has a route (Event.Waiting).
type WaitReason string

// WaitIPOnly: the message was sealed in the IP layout (long text and other
// IP-only content, design §8.3), there is no IP route to the buddy, and the
// mesh route the buddy has can never carry it. It waits for an IP route.
const WaitIPOnly WaitReason = "ip-only"

// meshPath is the mesh path a message takes.
type meshPath uint8

const (
	pathNone meshPath = iota
	pathDM
	pathBroadcast
)

func (p meshPath) maxAttempts() int {
	if p == pathDM {
		return MaxDMAttempts
	}
	return MaxBroadcastAttempts
}

// meshPlan is the mesh path to a buddy right now.
type meshPlan struct {
	path meshPath
	node uint32
	hops int
}

// meshPlan decides the mesh path to the buddy (design §7.2 rule 2 and the
// broadcast fallback of §6.2): a DM when the buddy's node number is known
// from authenticated content and our radio heard that node recently; a
// broadcast when the node number is unknown; none when there is no radio,
// the buddy says it has none, or its node hasn't been heard (broadcasting
// then would go out on the same air the node wasn't heard on).
func (r *Router) meshPlan(id int64, now time.Time) meshPlan {
	if r.cfg.Mesh == nil || !r.cfg.Mesh.Available() {
		return meshPlan{}
	}
	tm := r.cfg.MeshTiming
	switch d := r.cfg.Reach.MeshRoute(id, now); d.State {
	case MeshHeard:
		hops := d.Hops
		if hops < 0 {
			hops = tm.DefaultHops
		}
		return meshPlan{path: pathDM, node: d.Node, hops: hops}
	case MeshUnknown:
		return meshPlan{path: pathBroadcast, hops: tm.DefaultHops}
	}
	return meshPlan{}
}

// meshTry is a message's progress on the mesh in the current round. A
// round ends when the message is acked, or its path's attempts are spent;
// then it waits for a reachability update (design §7.2 rule 5). It lives in
// memory only: a restart starts a new round.
type meshTry struct {
	path  meshPath
	tries int
	// wait: no mesh send before then (a DM's retry backoff, a broadcast's
	// ACK timeout).
	wait time.Time
	// flight: a broadcast awaiting its ACK. It counts toward the Window,
	// and no other path is tried meanwhile (one mesh path per attempt).
	flight bool
	mask   uint16 // the ACK bitmap when last sent: a change ends a flight
	done   bool   // round over
}

// reset starts a new round on a reachability update, keeping a broadcast's
// flight: its ACK may still be on the air.
func (t *meshTry) reset() {
	t.tries, t.done = 0, false
	if !t.flight {
		t.wait = time.Time{}
	}
}

// meshStep sends m on the mesh if it is due (design §8.8): a DM round is
// the send and, after a firmware failure and DMRetryBackoff, one retry of
// the frames not acked; a broadcast round is up to MaxBroadcastAttempts
// sends of the fragments not acked, each waiting BroadcastAckTimeout for
// the app ACK, or less if an ACK comes. Only the flush job of the buddy
// touches st.mesh.
func (r *Router) meshStep(ctx context.Context, l *lease, st *bstate, m *store.OutgoingMeta, plan meshPlan,
	force forceFlags, now time.Time, meshRetryAt *time.Time, inflight *int, at func(time.Time)) {
	tm := r.cfg.MeshTiming
	t := st.mesh[m.ID]
	if t == nil {
		if m.Attempts > 0 && !force.mesh() {
			// Sent before: on IP, whose ACK may still come, or on the mesh
			// before a restart, which forgot how. Don't put it on the air
			// before the ACK could have come back.
			var end time.Time
			if m.SentRoute == RouteMesh {
				end = m.LastAttempt.Add(tm.BroadcastAckTimeout(m.FragCount, tm.DefaultHops))
			} else {
				end = m.LastAttempt.Add(min(r.RetryDelay(m.ID, m.Attempts), r.cfg.AckTimeout))
			}
			if now.Before(end) {
				*inflight++
				at(end)
				return
			}
		}
		t = &meshTry{path: plan.path}
		st.mesh[m.ID] = t
	}
	if t.flight && m.AckedMask != t.mask {
		// The ACK came: send what it lacks now (selective repeat).
		t.flight, t.wait = false, time.Time{}
	}
	if now.Before(t.wait) {
		if t.flight {
			*inflight++
		}
		at(t.wait)
		return
	}
	t.flight = false
	if t.path != plan.path {
		// The node number became known, or was lost: a new round on the
		// new path. The old path's attempt is over (its flight ended
		// above), so an attempt still uses one mesh path.
		*t = meshTry{path: plan.path}
	}
	if t.done {
		return
	}
	if t.tries >= t.path.maxAttempts() {
		r.meshGiveUp(t, m)
		return
	}
	if now.Before(*meshRetryAt) {
		at(*meshRetryAt)
		return
	}
	if t.path == pathBroadcast && *inflight >= r.cfg.Window {
		return
	}

	res := r.sendMesh(ctx, l, plan, m, now)
	if !res.retryAt.IsZero() {
		*meshRetryAt = res.retryAt
		at(res.retryAt)
	}
	if ctx.Err() != nil || !res.tried {
		return
	}
	t.tries++
	end := r.clock.Now()
	switch t.path {
	case pathDM:
		if res.acked {
			delete(st.mesh, m.ID)
			return
		}
		r.n.meshDMFailed.Add(1)
		r.log.Debug("router: mesh DM not acked", "buddy", m.BuddyID, "msg_id", m.MsgID, "node", plan.node,
			"try", t.tries, "err", res.err)
		if t.tries >= MaxDMAttempts {
			r.meshGiveUp(t, m)
			return
		}
		t.wait = end.Add(tm.DMRetryBackoff(res.unacked, plan.hops))
		at(t.wait)
	case pathBroadcast:
		t.flight, t.mask = true, res.mask
		t.wait = end.Add(tm.BroadcastAckTimeout(res.n, plan.hops))
		*inflight++
		at(t.wait)
	}
}

func (r *Router) meshGiveUp(t *meshTry, m *store.OutgoingMeta) {
	t.done = true
	r.n.meshRoundsSpent.Add(1)
	r.log.Info("router: mesh attempts spent; queued until a reachability update", "buddy", m.BuddyID,
		"msg_id", m.MsgID, "dm", t.path == pathDM, "tries", t.tries)
}

// meshSent is the outcome of one mesh send of a message.
type meshSent struct {
	// tried: the radio took the frames (a broadcast), or the firmware
	// tried to deliver them (a DM, even a failed one).
	tried   bool
	n       int    // frames sent
	unacked int    // a DM's frames the firmware didn't get acked
	acked   bool   // every fragment is acked now
	mask    uint16 // the ACK bitmap when the frames were sent
	err     error
	retryAt time.Time // after a failed broadcast: no mesh sends to the buddy before then
}

// sendMesh sends m's unacked fragments, exactly as stored, along plan and
// records the attempt with route RouteMesh. A DM's firmware acks are merged
// into the message's ACK bitmap like an app ACK's: every fragment acked by
// the buddy's radio is delivered (design §8.8).
func (r *Router) sendMesh(ctx context.Context, l *lease, plan meshPlan, m *store.OutgoingMeta, now time.Time) meshSent {
	o, err := r.cfg.Store.Outgoing(ctx, m.ID)
	if err != nil {
		if ctx.Err() == nil {
			r.log.Error("router: loading frames", "outbox_id", m.ID, "err", err)
		}
		return meshSent{}
	}
	if o.State != store.Queued || o.Layout != frame.LayoutMesh {
		return meshSent{}
	}
	var frames [][]byte
	var idx []int
	for i, f := range o.Frames {
		if o.AckedMask&(1<<i) == 0 {
			frames = append(frames, f)
			idx = append(idx, i)
		}
	}
	if len(frames) == 0 {
		return meshSent{}
	}
	tm := r.cfg.MeshTiming
	sentAt := r.clock.Now()
	res := meshSent{n: len(frames), mask: o.AckedMask}
	var have uint16
	switch plan.path {
	case pathDM:
		var acked []bool
		res.err = r.meshCall(ctx, l, tm.DMSendTimeout(len(frames), plan.hops), func(c context.Context) (err error) {
			acked, err = r.cfg.Mesh.SendDM(c, plan.node, frames)
			return err
		})
		if ctx.Err() != nil {
			return meshSent{}
		}
		for i := range idx {
			if i < len(acked) && acked[i] {
				have |= 1 << idx[i]
			} else {
				res.unacked++
			}
		}
		r.n.meshDMSends.Add(1)
		// A DM that failed outright (no radio, say) still counts against
		// the round, so a broken radio isn't hammered; it is recorded as
		// an attempt only if the firmware got a frame through or said
		// nothing went wrong.
		res.tried = true
		if res.err != nil {
			r.n.sendFailures.Add(1)
			if have == 0 {
				return res
			}
		}
	default:
		res.err = r.meshCall(ctx, l, tm.BroadcastSendTimeout(len(frames)), func(c context.Context) error {
			return r.cfg.Mesh.Broadcast(c, frames)
		})
		if ctx.Err() != nil {
			return meshSent{}
		}
		if res.err != nil {
			r.n.sendFailures.Add(1)
			r.mu.Lock()
			st := r.state(m.BuddyID)
			st.meshFails++
			// Same backoff as a Transport failure's.
			st.meshRetryAt = now.Add(r.RetryDelay(-m.BuddyID, st.meshFails))
			retryAt := st.meshRetryAt
			r.mu.Unlock()
			r.log.Debug("router: mesh broadcast failed", "buddy", m.BuddyID, "err", res.err)
			return meshSent{err: res.err, retryAt: retryAt}
		}
		r.mu.Lock()
		r.state(m.BuddyID).meshFails, r.state(m.BuddyID).meshRetryAt = 0, time.Time{}
		r.mu.Unlock()
		r.n.meshBroadcasts.Add(1)
		res.tried = true
	}
	r.n.sends.Add(1)
	r.n.framesSent.Add(uint64(len(frames)))
	r.n.meshFramesSent.Add(uint64(len(frames)))
	if o.Attempts > 0 {
		r.n.retries.Add(1)
	}
	r.ackMu.Lock()
	defer r.ackMu.Unlock()
	if !r.recordSendLocked(ctx, o, now, sentAt, RouteMesh) {
		return res
	}
	if have != 0 {
		cur, _, err := r.mergeAckLocked(ctx, o.BuddyID, o.MsgID, have)
		if err != nil {
			if ctx.Err() == nil {
				r.log.Error("router: recording mesh DM acks", "outbox_id", m.ID, "err", err)
			}
			return res
		}
		res.acked = cur != nil && cur.State == store.Acked
	}
	return res
}

// meshCall runs a MeshSender call for up to timeout. Mesh sends take
// seconds to minutes, so the job gives its worker slot up meanwhile; the
// radio (the MeshSender) queues and paces them.
func (r *Router) meshCall(ctx context.Context, l *lease, timeout time.Duration, f func(context.Context) error) error {
	l.release()
	defer l.acquire(ctx)
	sctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return f(sctx)
}

// noteIPOnly emits WaitIPOnly once for a message that only an IP route can
// carry while the buddy has only a mesh route.
func (r *Router) noteIPOnly(st *bstate, m *store.OutgoingMeta) {
	if st.ipOnly[m.ID] {
		return
	}
	st.ipOnly[m.ID] = true
	e := eventOf(&m.Outgoing, stateOf(&m.Outgoing), m.FragCount)
	e.Waiting = WaitIPOnly
	r.emit(e)
}

// RadioChanged reports that the radio came up or went away. Every buddy
// with queued messages is flushed, and mesh rounds start over (design §7.2
// rule 5: our own reachability changed).
func (r *Router) RadioChanged(ctx context.Context) error {
	ids, err := r.cfg.Store.PendingBuddies(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		r.schedule(id, forceMesh)
	}
	return nil
}

// MeshRouteChanged reports an authenticated mesh reachability update for
// the buddy (an accepted mesh hint: ReachTable.OnMeshChange), or that the
// node their hint names was just heard after a quiet spell
// (ReachTable.NodeHeard). Mesh rounds of its queued messages start over
// now, including ones that spent their attempts; IP backoff is left alone.
// It doesn't block.
func (r *Router) MeshRouteChanged(buddyID int64) { r.schedule(buddyID, forceMesh) }

// meshAckable reports whether a message of type ct may be acked on the
// mesh: only the content types this build knows (design §7.5). Unknown
// ones are acked on IP only.
func meshAckable(ct frame.ContentType) bool { return ct >= frame.IM && ct <= frame.Rotate }
