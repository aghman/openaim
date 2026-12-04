package daemon

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/aghman/openaim/internal/body"
	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/identity"
	"github.com/aghman/openaim/internal/presence"
	"github.com/aghman/openaim/internal/store"
	pb "github.com/aghman/openaim/internal/wirepb"
)

// Mesh presence beacons (design §6.2, spec/wire.md §12, docs/presence.md).
//
// Sending: a scheduler seals a BEACON carrying our PRESENCE (state, idle
// time, away rev, our radio's node number) under our presence key and hands
// it to a BeaconSink: on startup (once a sink is attached), on a change to
// what buddies see (coalesced: at most one per BeaconMinGap, but a change
// always gets out), every BeaconInterval ± BeaconJitter while we're not
// signed off, when IP to a buddy is lost (at most one per BeaconIPLossGap,
// see ipLost), and an OFFLINE one on a clean shutdown. With no sink
// nothing is sealed.
//
// Receiving: handleBeaconFrame authenticates a BEACON heard on the mesh
// against every accepted buddy's (presence key, beacon key) pairs, keeps the
// newest timestamp per buddy in the store, and feeds the PRESENCE to the
// presence tracker as proof of life (ReceivedLive) and its node number to
// the mesh hint hook.
//
// The mesh transport (openaim-2zy.9) wires this up: setBeaconSink with the
// airtime governor behind it (class Presence, Key "beacon", StaleAfter a
// few minutes, then Radio.Broadcast), setBeaconMeshNode with
// Radio.MyNodeNum, setBeaconMeshHint with the router's ReachTable, and
// handleBeaconFrame for every inbound kind-4 frame.

// Beacon timings.
const (
	// BeaconInterval ± BeaconJitter is the gap between periodic beacons
	// (design §6.2: ~30 minutes, two an hour within the airtime budget).
	BeaconInterval = 30 * time.Minute
	BeaconJitter   = 5 * time.Minute
	// BeaconMinGap is the least time between two beacons sent for changes
	// of our state: a burst of changes costs one beacon, sent BeaconMinGap
	// after the previous one, with the state as it is then.
	BeaconMinGap = time.Minute
	// BeaconIPLossGap is the least time between two beacons sent because
	// IP to a buddy was lost (ipLost): a link that flaps costs one beacon
	// per gap, however often it goes down.
	BeaconIPLossGap = 10 * time.Minute
	// BeaconLiveSkew: a beacon whose timestamp is within this of our clock
	// was just sent, so hearing it proves the buddy is there now
	// (presence.Tracker.ReceivedLive). An older one, which the window still
	// accepts (sealed long ago and kept back, or replayed by someone who
	// recorded it), only says what their state was (Received). It matches
	// the window's 10 minutes ahead, and allows for a beacon that waited
	// for airtime before it went out.
	BeaconLiveSkew = 10 * time.Minute
	// beaconSendTimeout bounds one hand-off to the sink, and the sign-off
	// beacon at shutdown.
	beaconSendTimeout = 3 * time.Second
)

// BeaconSink takes our sealed BEACON frames (frame.BeaconLen bytes each) to
// the mesh. Beacons are never retried: a lost one is replaced by the next.
type BeaconSink interface {
	SendBeacon(ctx context.Context, frame []byte) error
}

// BeaconSinkFunc adapts a function to BeaconSink.
type BeaconSinkFunc func(ctx context.Context, frame []byte) error

// SendBeacon calls f.
func (f BeaconSinkFunc) SendBeacon(ctx context.Context, frame []byte) error { return f(ctx, frame) }

// beaconClock schedules beacons; tests inject a fake one.
type beaconClock interface {
	Now() time.Time
	// AfterFunc calls f in its own goroutine once d has passed.
	AfterFunc(d time.Duration, f func()) beaconTimer
}

type beaconTimer interface{ Stop() bool }

type realBeaconClock struct{ now func() time.Time }

func (c realBeaconClock) Now() time.Time { return c.now() }

func (c realBeaconClock) AfterFunc(d time.Duration, f func()) beaconTimer {
	return time.AfterFunc(d, f)
}

// beacons is the node's beacon state.
type beacons struct {
	n *Node

	// mu guards the scheduler and the hooks.
	mu       sync.Mutex
	clock    beaconClock
	rand     func() float64 // [0, 1), for the periodic jitter
	sink     BeaconSink
	meshNode func() uint32
	meshHint func(buddyID int64, node uint32, at time.Time)
	tracker  *presence.Tracker // used when there is no IP network
	closed   bool
	timer    beaconTimer
	timerAt  time.Time
	gen      uint64    // the current timer's; older timers do nothing
	lastSent time.Time // when the scheduler last fired a send
	periodic time.Time // the next periodic beacon; zero: none
	changed  bool      // a change of our state waits to go out
	force    bool      // send the next one even if nothing changed
	ipLostAt time.Time // when ipLost last asked for a beacon

	// sendMu serializes sealing, so timestamps strictly increase.
	sendMu    sync.Mutex
	senderKey []byte
	sender    *frame.BeaconSender
	lastTS    uint32
	lastBody  []byte         // the PRESENCE body of the last beacon sent
	lastState presence.State // its state; 0: none sent yet

	// rmu guards the receiving side's tag table.
	rmu        sync.Mutex
	table      *frame.BeaconTable
	tableUntil time.Time // a previous key pair's overlap ends
	keysGen    uint64    // bumped when a buddy's keys or state change
	tableGen   uint64
	newest     *store.BeaconNewest
}

func newBeacons(n *Node) *beacons {
	b := &beacons{n: n, clock: realBeaconClock{n.now}, rand: rand.Float64, newest: n.store.BeaconNewest()}
	b.newest.OnError = func(err error) { n.log.Warn("beacon newest-timestamp store failed; dropping the beacon", "err", err) }
	return b
}

// ---- hooks for the mesh transport

// setBeaconSink attaches the mesh (nil detaches it). Attaching one sends a
// beacon as soon as it may (startup) and starts the periodic ones.
func (n *Node) setBeaconSink(s BeaconSink) {
	b := n.bcn
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.sink = s
	if s == nil {
		b.stopTimerLocked()
		b.periodic, b.changed, b.force = time.Time{}, false, false
		return
	}
	b.changed, b.force = true, true
	b.rescheduleLocked(b.clock.Now())
}

// setBeaconMeshNode sets where our radio's node number comes from
// (mesh.Radio.MyNodeNum); nil, or 0 from it, falls back to the tracker's.
func (n *Node) setBeaconMeshNode(f func() uint32) {
	n.bcn.mu.Lock()
	n.bcn.meshNode = f
	n.bcn.mu.Unlock()
}

// setBeaconMeshHint sets the hook that learns a buddy's radio from their
// beacons (router.ReachTable); nil drops the hints.
func (n *Node) setBeaconMeshHint(f func(buddyID int64, node uint32, at time.Time)) {
	n.bcn.mu.Lock()
	n.bcn.meshHint = f
	n.bcn.mu.Unlock()
}

// setBeaconTracker sets the presence tracker beacons feed when there is no
// IP network (which brings its own).
func (n *Node) setBeaconTracker(t *presence.Tracker) {
	n.bcn.mu.Lock()
	n.bcn.tracker = t
	n.bcn.mu.Unlock()
}

func (b *beacons) presenceTracker() *presence.Tracker {
	if b.n.net != nil {
		return b.n.net.pres
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tracker
}

// ---- sending

// ownChanged notes that what buddies see of us may have changed. A beacon
// goes out unless it would say the same as the last one.
func (b *beacons) ownChanged() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sink == nil || b.closed {
		return
	}
	b.changed = true
	b.rescheduleLocked(b.clock.Now())
}

// ipLost notes that IP to a buddy shown present was lost: their last
// session with us went down, because they or we dropped off IP. Their
// daemon starts the door-close grace for us unless it heard us live on the
// mesh within its MeshTimeout, which it hasn't if it came online since our
// last beacon, or missed it. So a beacon goes out as soon as BeaconMinGap
// allows, saying the same as the last one if nothing changed, well within
// the grace (presence.DefaultGrace). It is broadcast, so one serves every
// buddy who lost us at about the same time, and one per BeaconIPLossGap
// serves a link that flaps. Without a sink (no radio) nothing happens, and
// the gap isn't taken.
func (b *beacons) ipLost() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sink == nil || b.closed {
		return
	}
	now := b.clock.Now()
	if !b.ipLostAt.IsZero() && now.Before(b.ipLostAt.Add(BeaconIPLossGap)) {
		return
	}
	b.ipLostAt = now
	b.changed, b.force = true, true
	b.rescheduleLocked(now)
}

func (b *beacons) stopTimerLocked() {
	if b.timer != nil {
		b.timer.Stop()
		b.timer, b.timerAt = nil, time.Time{}
	}
	b.gen++
}

// rescheduleLocked sets the timer for the next beacon due: a pending
// change at BeaconMinGap after the last send, or the periodic one.
func (b *beacons) rescheduleLocked(now time.Time) {
	var at time.Time
	if b.changed {
		at = now
		if next := b.lastSent.Add(BeaconMinGap); !b.lastSent.IsZero() && next.After(now) {
			at = next
		}
	}
	if !b.periodic.IsZero() && (at.IsZero() || b.periodic.Before(at)) {
		at = b.periodic
	}
	if b.timer != nil && at.Equal(b.timerAt) {
		return
	}
	b.stopTimerLocked()
	if at.IsZero() {
		return
	}
	gen := b.gen
	b.timerAt = at
	b.timer = b.clock.AfterFunc(at.Sub(now), func() { b.fire(gen) })
}

// fire runs when the timer goes off: it sends the beacon that is due, if
// any, and schedules the next.
func (b *beacons) fire(gen uint64) {
	b.mu.Lock()
	if gen != b.gen || b.sink == nil || b.closed {
		b.mu.Unlock()
		return
	}
	b.timer, b.timerAt = nil, time.Time{}
	now := b.clock.Now()
	changeDue := b.changed && (b.lastSent.IsZero() || !now.Before(b.lastSent.Add(BeaconMinGap)))
	periodicDue := !b.periodic.IsZero() && !now.Before(b.periodic)
	if !changeDue && !periodicDue {
		b.rescheduleLocked(now)
		b.mu.Unlock()
		return
	}
	force := b.force || periodicDue
	b.changed, b.force, b.lastSent = false, false, now
	sink := b.sink
	b.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), beaconSendTimeout)
	state, sent := b.send(ctx, sink, now, force, false)
	cancel()

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sink == nil || b.closed {
		return
	}
	// The periodic beacons run from the last one sent; a change that
	// turned out to change nothing leaves them alone.
	if sent || periodicDue || b.periodic.IsZero() {
		b.periodic = now.Add(b.jitteredLocked())
	}
	if state == presence.Offline {
		b.periodic = time.Time{}
	}
	b.rescheduleLocked(b.clock.Now())
}

func (b *beacons) jitteredLocked() time.Duration {
	return BeaconInterval + time.Duration((2*b.rand()-1)*float64(BeaconJitter))
}

// ownPresence is the PRESENCE a beacon carries now: the tracker's view of
// us if there is one (idleness included), else our saved state. The node
// number is the radio's when it knows one.
func (b *beacons) ownPresence(now time.Time) *pb.Presence {
	var p *pb.Presence
	if t := b.presenceTracker(); t != nil {
		o := t.Own()
		p = &pb.Presence{State: o.State.Proto(), AwayRev: o.AwayRev, MyMeshNode: o.MeshNode}
		if o.Idle && o.State != presence.Offline {
			m := now.Sub(o.IdleSince) / time.Minute
			p.IdleMinutes = uint32(min(max(m, 1), body.MaxIdleMinutes))
		}
	} else {
		own := b.n.Presence()
		p = &pb.Presence{State: presence.State(own.State).Proto(), AwayRev: presence.AwayRev(own.Away)}
	}
	b.mu.Lock()
	f := b.meshNode
	b.mu.Unlock()
	if f != nil {
		if node := f(); node != 0 {
			p.MyMeshNode = node
		}
	}
	return p
}

// send seals a beacon with our presence (OFFLINE when signOff) and hands
// it to sink. Unless force, a beacon that would say what the last one said
// isn't sent. Nothing is sent while we're signed off, except the one
// OFFLINE beacon that says so, nor before we have a presence key and an
// accepted buddy to hear it. It returns the state we're in, and whether a
// beacon went to the sink.
func (b *beacons) send(ctx context.Context, sink BeaconSink, now time.Time, force, signOff bool) (state presence.State, sent bool) {
	b.sendMu.Lock()
	defer b.sendMu.Unlock()
	n := b.n
	p := b.ownPresence(now)
	if signOff {
		p.State, p.IdleMinutes = pb.PresenceState_PRESENCE_STATE_OFFLINE, 0
	}
	state = presence.State(p.GetState())
	if state == presence.Offline && (b.lastState == 0 || b.lastState == presence.Offline) {
		return state, false
	}
	_, raw, err := body.Marshal(p)
	if err != nil {
		n.log.Warn("building our beacon", "err", err)
		return state, false
	}
	if !force && b.lastState != 0 && bytes.Equal(raw, b.lastBody) {
		return state, false
	}
	key, err := n.store.PresenceKey(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return state, false // no buddy ever accepted: nobody holds a key
	} else if err != nil {
		n.log.Warn("reading our presence key for a beacon", "err", err)
		return state, false
	}
	if c, err := n.store.CountBuddies(ctx, store.Accepted); err != nil || c == 0 {
		return state, false
	}
	if b.sender == nil || !bytes.Equal(b.senderKey, key) {
		if b.sender, err = frame.NewBeaconSender(n.id, key); err != nil {
			n.log.Warn("making our beacon key", "err", err)
			return state, false
		}
		b.senderKey = key
	}
	ts := frame.Timestamp(now)
	if ts <= b.lastTS {
		ts = b.lastTS + 1 // strictly increasing (spec/wire.md §12.2)
	}
	in := frame.Inner{Type: frame.Presence, Time: ts, Body: raw}
	sealed, err := b.sender.Seal(in.Marshal())
	if err != nil {
		n.log.Warn("sealing our beacon", "err", err)
		return state, false
	}
	b.lastTS = ts
	err = sink.SendBeacon(ctx, sealed.Frame)
	n.met.beaconsSent.With(okLabel(err)).Inc()
	if err != nil {
		n.log.Debug("beacon not sent", "err", err)
		return state, false
	}
	b.lastBody, b.lastState = raw, state
	return state, true
}

// close stops the scheduler and, if a beacon said we were here, sends one
// saying we signed off.
func (b *beacons) close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	b.stopTimerLocked()
	sink := b.sink
	b.mu.Unlock()
	if sink == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), beaconSendTimeout)
	defer cancel()
	b.send(ctx, sink, b.clock.Now(), true, true)
}

// ---- receiving

// keysChanged notes that a buddy's key pairs or state changed, so the tag
// table is rebuilt before the next beacon is opened. Call it after the
// change is stored.
func (b *beacons) keysChanged() {
	if b == nil {
		return
	}
	b.rmu.Lock()
	b.keysGen++
	b.rmu.Unlock()
}

// keyring returns the tag table for now, rebuilding it when our day
// changed, a key pair's overlap ended, or keys changed.
func (b *beacons) keyring(ctx context.Context, now time.Time) (*frame.BeaconTable, error) {
	b.rmu.Lock()
	defer b.rmu.Unlock()
	if b.table != nil && b.tableGen == b.keysGen && b.table.Day() == frame.Day(now) &&
		(b.tableUntil.IsZero() || now.Before(b.tableUntil)) {
		return b.table, nil
	}
	gen := b.keysGen
	peers, until, err := b.n.store.BeaconPeers(ctx, now)
	if err != nil {
		return nil, err
	}
	buddies := make([]frame.BeaconBuddy, 0, len(peers))
	for _, p := range peers {
		bb := frame.BeaconBuddy{ID: p.BuddyID}
		for _, k := range p.Keys {
			if _, err := identity.ParsePublicKey(k.Verify[:]); err == nil && len(k.Presence) == 32 {
				bb.Keys = append(bb.Keys, k)
			}
		}
		if len(bb.Keys) > 0 {
			buddies = append(buddies, bb)
		}
	}
	t, err := frame.NewBeaconTable(now, buddies)
	if err != nil {
		return nil, err
	}
	b.table, b.tableUntil, b.tableGen = t, until, gen
	return t, nil
}

// beaconResult is the metrics label for what became of an inbound beacon.
func beaconResult(err error) string {
	switch {
	case err == nil:
		return "accepted"
	case errors.Is(err, frame.ErrUnknownTag):
		return "unknown_tag"
	case errors.Is(err, frame.ErrAuth):
		return "auth"
	case errors.Is(err, frame.ErrBeaconNotNewer):
		return "replay"
	case errors.Is(err, frame.ErrStale):
		return "stale"
	case errors.Is(err, frame.ErrMalformed), errors.Is(err, frame.ErrNotBeacon):
		return "malformed"
	}
	return "error"
}

// errBeaconIgnored: the beacon authenticated, but its buddy is no longer
// accepted (blocked or removed since the table was built).
var errBeaconIgnored = errors.New("daemon: beacon from a buddy who isn't accepted")

// handleBeaconFrame processes one BEACON frame heard on the mesh at now.
// Every outcome is counted in openaim_beacons_received_total; nothing is
// logged per frame above debug level. The error says why a frame was
// dropped.
func (n *Node) handleBeaconFrame(raw []byte, now time.Time) error {
	b := n.bcn
	ctx := context.Background()
	t, err := b.keyring(ctx, now)
	if err != nil {
		n.met.beaconsIn.With("error").Inc()
		n.log.Warn("building the beacon tag table", "err", err)
		return err
	}
	r := frame.BeaconReceiver{Keys: t, Newest: b.newest, Now: func() time.Time { return now }}
	got, err := r.Accept(raw)
	if err != nil {
		n.met.beaconsIn.With(beaconResult(err)).Inc()
		n.log.Debug("beacon dropped", "err", err)
		return err
	}
	var errs []error
	for _, bc := range got {
		err := b.deliver(ctx, bc, now)
		n.met.beaconsIn.With(beaconResult(err)).Inc()
		if err != nil {
			n.log.Debug("beacon not delivered", "err", err)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// deliver hands an accepted beacon to presence and the mesh hint.
func (b *beacons) deliver(ctx context.Context, bc frame.Beacon, now time.Time) error {
	n := b.n
	id, ok := bc.ID.(int64)
	if !ok {
		return errBeaconIgnored
	}
	bud, err := n.store.Buddy(ctx, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && bud.State != store.Accepted) {
		return errBeaconIgnored
	} else if err != nil {
		return err
	}
	msg, err := body.Unmarshal(frame.Presence, bc.Inner.Body)
	if err != nil {
		return errors.Join(frame.ErrMalformed, err)
	}
	p := msg.(*pb.Presence)
	if t := b.presenceTracker(); t != nil {
		st := presence.StampOf(bc.Inner)
		skew := now.Sub(frame.TimeOf(bc.Inner.Time))
		if skew <= BeaconLiveSkew && skew >= -BeaconLiveSkew {
			err = t.ReceivedLive(bud.Key, st, p)
		} else {
			err = t.Received(bud.Key, st, p)
		}
		if err != nil && !errors.Is(err, presence.ErrStale) && !errors.Is(err, presence.ErrClosed) {
			n.log.Debug("beacon presence not applied", "buddy", bud.Key.KeyID(), "err", err)
		}
	}
	if node := p.GetMyMeshNode(); node != 0 {
		b.mu.Lock()
		hint := b.meshHint
		b.mu.Unlock()
		if hint != nil {
			hint(id, node, now)
		}
	}
	return nil
}
