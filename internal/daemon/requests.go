package daemon

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	ma "github.com/multiformats/go-multiaddr"
	"google.golang.org/protobuf/proto"

	"github.com/aghman/openaim/internal/body"
	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/identity"
	"github.com/aghman/openaim/internal/invite"
	"github.com/aghman/openaim/internal/store"
	pb "github.com/aghman/openaim/internal/wirepb"
)

// Buddy requests and acceptance (design §5.4, spec/wire.md §11).
//
//   - AddBuddy seals a BUDDY_REQUEST once as a FIRST_CONTACT, persists it
//     with the new pending_out buddy, and hands it to the FrameSink.
//   - An incoming request makes the sender a pending_in buddy (repeat
//     requests merge). Nothing is sent back: approval is required, and
//     strangers are never answered automatically.
//   - AcceptBuddy derives the pairwise keys, starts recognizing the buddy's
//     frames and sends BUDDY_ACCEPT (our presence key, recovery key and
//     reachability) as a DATA frame.
//   - A BUDDY_ACCEPT from a pending_out buddy makes them accepted; we answer
//     it once with our own BUDDY_ACCEPT, so they get our presence key too.
//     That reply goes only to a key we chose to add.
//   - Two requests that cross (each side added the other) count as
//     acceptance on both sides, for the same reason.
//
// TODO(M3): issue the buddy a delivery token for our gateways and mailboxes
// on accept (design §5.4, §7.3, §7.4).

// Errors for request handling.
var (
	// ErrNotPending: the call needs a pending request, and the buddy has
	// none in that direction.
	ErrNotPending = errors.New("daemon: no pending request from this buddy")
	// ErrRequestInData: a BUDDY_REQUEST arrived in a DATA frame. It is valid
	// only inside a first contact (spec/wire.md §11.6), so it is dropped.
	ErrRequestInData = errors.New("daemon: BUDDY_REQUEST in a DATA frame dropped")
	// ErrNotRequest: a first contact that wasn't a BUDDY_REQUEST, dropped.
	ErrNotRequest = errors.New("daemon: first contact is not a buddy request")
	// ErrTooManyRequests: a request from a new key was dropped because
	// Config.MaxPendingRequests are already waiting.
	ErrTooManyRequests = errors.New("daemon: too many buddy requests waiting")
	// ErrNotBlocked: UnblockBuddy on a buddy that isn't blocked.
	ErrNotBlocked = errors.New("daemon: buddy is not blocked")
)

// DefaultMaxPendingRequests bounds pending_in buddies (requests waiting for
// an answer) when Config.MaxPendingRequests is zero.
const DefaultMaxPendingRequests = 256

func (n *Node) maxPendingIn() int {
	if n.cfg.MaxPendingRequests > 0 {
		return n.cfg.MaxPendingRequests
	}
	return DefaultMaxPendingRequests
}

// metaPresenceKey holds our 32-byte presence key (design §5.1), made on the
// first accept. It is a symmetric secret shared with every buddy, so unlike
// the identity seed it lives in the database.
const metaPresenceKey = store.MetaPresenceKey

// PresenceKeyOverlap is how long a buddy's previous presence key is kept,
// for decrypting only, once a BUDDY_ACCEPT from them brings a new one
// (store.Peer.PresenceKeys). Mesh beacons (M2) they sealed before rotating
// may still be in flight, or held by a relay or mailbox, when the new key
// arrives over IP; an hour covers two beacon intervals (~30 minutes each,
// design §8.6), and anything older is stale presence anyway. The sender
// never seals with the old key again: the overlap is on the receiving side
// only, so it gives the removed buddy nothing new.
const PresenceKeyOverlap = time.Hour

// presenceKey returns our presence key, making and saving it if needed.
// Caller holds writeMu.
func (n *Node) presenceKey(ctx context.Context) ([]byte, error) {
	k, err := n.store.PresenceKey(ctx)
	if err == nil {
		return k, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if k, err = newPresenceKey(); err != nil {
		return nil, err
	}
	if err := n.store.SetPresenceKey(ctx, k); err != nil {
		return nil, err
	}
	n.log.Info("presence key created")
	return k, nil
}

func newPresenceKey() ([]byte, error) {
	k := make([]byte, 32)
	_, err := rand.Read(k)
	return k, err
}

// rotatePresenceLocked replaces our presence key with a new one and seals a
// BUDDY_ACCEPT carrying it into the outbox of every accepted buddy (design
// §5.4, spec/wire.md §11.6): one store transaction, which also clears the
// rotation-due mark that RemoveBuddy and BlockBuddy set with the change
// that called for it. The router (or dispatchAccepts, without a network)
// sends them, and retries until each is acked, so a buddy who is offline
// now gets the key when they come back. With no presence key yet there is
// nothing to rotate. Caller holds writeMu, then calls dispatchAccepts.
func (n *Node) rotatePresenceLocked(ctx context.Context) ([]*pendingAccept, error) {
	if _, err := n.store.PresenceKey(ctx); errors.Is(err, store.ErrNotFound) {
		return nil, n.store.ClearPresenceRotationDue(ctx)
	} else if err != nil {
		return nil, err
	}
	k, err := newPresenceKey()
	if err != nil {
		return nil, err
	}
	seal, err := n.acceptSealer(k)
	if err != nil {
		return nil, err
	}
	msgs, err := n.store.RotatePresenceKey(ctx, k, seal)
	if err != nil {
		return nil, err
	}
	accs := make([]*pendingAccept, len(msgs))
	for i, m := range msgs {
		accs[i] = &pendingAccept{buddy: m.Buddy, out: m.Out, reach: n.peerReach(ctx, m.Buddy.ID)}
	}
	n.met.presenceRotations.Inc()
	n.log.Info("presence key rotated", "buddies", len(accs))
	return accs, nil
}

// dispatchAccepts hands the BUDDY_ACCEPTs a rotation queued to the router,
// or to the sink without a network. Call it without writeMu held.
func (n *Node) dispatchAccepts(ctx context.Context, accs []*pendingAccept) {
	for _, a := range accs {
		if n.net != nil {
			n.net.queued(a.buddy.ID)
			continue
		}
		n.sendAccept(ctx, a)
	}
}

// revokeDeliveryTokens revokes the delivery tokens we issued buddy b for
// our gateways and mailboxes, when b is removed or blocked (design §5.4,
// §7.3: the gateway is sent a revocation for b's token index).
//
// TODO(M3): delivery tokens don't exist yet, so there is nothing to revoke.
// Once they do, this is where the revocations are queued (persisted with
// the removal, like the presence key rotation, so a crash can't skip them).
func (n *Node) revokeDeliveryTokens(_ context.Context, _ store.Buddy) {}

// contactHint is our contact hint for invites and REACH, or "": the
// configured one, else the network's relay circuit.
func (n *Node) contactHint() string {
	var h string
	switch {
	case n.cfg.ContactHint != nil:
		h = n.cfg.ContactHint()
	case n.net != nil:
		h = n.net.contactHint()
	}
	if h == "" {
		return ""
	}
	a, err := invite.CheckContactHint(h)
	if err != nil {
		n.log.Warn("ignoring unusable contact hint", "err", err)
		return ""
	}
	return a.String()
}

// recoveryKeyBytes is our recovery public key for a body, or nil.
func (n *Node) recoveryKeyBytes() []byte {
	if k := n.RecoveryKey(); k != nil {
		return k[:]
	}
	return nil
}

// sealRequest builds and seals our BUDDY_REQUEST to k: once, in the mesh
// layout if it fits (so it can take any route), else the IP layout. With a
// radio, a request too big for the mesh is trimmed until it fits
// (trimForMesh), so it can go by radio too; one that still doesn't fit is
// IP-only. contactHint and meshNode say where it goes (DeliveryTarget).
func (n *Node) sealRequest(k identity.PublicKey, greeting, contactHint string, meshNode uint32) (*store.OutRequest, error) {
	req := &pb.BuddyRequest{
		DisplayName: n.cfg.DisplayName, Greeting: greeting, Reach: n.ourReach(),
		RecoveryKey: n.recoveryKeyBytes(), Caps: caps(),
	}
	ts := frame.Timestamp(n.now())
	raw, err := requestInner(req, ts)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	l := frame.LayoutMesh
	if len(raw) > frame.FirstContactMaxInner(l) {
		l = frame.LayoutIP
		if n.radioConfigured() {
			if t, left := trimForMesh(req, ts); t != nil {
				raw, l = t, frame.LayoutMesh
				n.log.Info("buddy request trimmed to fit the mesh", "buddy", k.KeyID(), "left_out", left)
			} else {
				n.log.Warn("buddy request too large for the mesh even trimmed; it goes by IP only", "buddy", k.KeyID(),
					"bytes", len(raw))
			}
		}
	}
	s, err := frame.SealFirstContact(n.id, k, l, raw, nil)
	if errors.Is(err, frame.ErrTooLarge) {
		return nil, fmt.Errorf("%w: the request is too large to send", ErrInvalid)
	} else if err != nil {
		return nil, err
	}
	return &store.OutRequest{E: s.E, MsgID: s.MsgID, Layout: s.Layout, ContactHint: contactHint, MeshNode: meshNode,
		SentTS: ts, Frames: s.Frames}, nil
}

// requestInner is the inner payload (spec/wire.md §6) of BUDDY_REQUEST req
// with timestamp ts.
func requestInner(req *pb.BuddyRequest, ts uint32) ([]byte, error) {
	_, b, err := body.Marshal(req)
	if err != nil {
		return nil, err
	}
	in := frame.Inner{Type: frame.BuddyRequest, Time: ts, Body: b}
	return in.Marshal(), nil
}

// trimForMesh makes the inner payload of a copy of req fit a mesh-layout
// first contact (two fragments, spec/wire.md §11.6), leaving out, in turn
// and only as far as needed:
//
//  1. the recovery key, and
//  2. CAPS: both travel again in the BUDDY_ACCEPT the requester sends
//     back once accepted (§11.6, "The requester replies once");
//  3. the REACH's IP addresses, last first (relay circuits come first), then
//     its IP hint. The mesh hint stays, so a BUDDY_ACCEPT can come back by
//     radio; the accepter finds us on IP by rendezvous lookups.
//
// The display name and greeting are never cut. It returns the payload and
// what was left out, or nil if even the shortest form doesn't fit: the
// request is IP-only.
func trimForMesh(req *pb.BuddyRequest, ts uint32) ([]byte, []string) {
	r := proto.Clone(req).(*pb.BuddyRequest)
	var left []string
	fits := func() []byte {
		raw, err := requestInner(r, ts)
		if err != nil || len(raw) > frame.FirstContactMaxInner(frame.LayoutMesh) {
			return nil
		}
		return raw
	}
	if r.RecoveryKey != nil {
		r.RecoveryKey = nil
		left = append(left, "recovery key")
		if raw := fits(); raw != nil {
			return raw, left
		}
	}
	if r.Caps != nil {
		r.Caps = nil
		left = append(left, "caps")
		if raw := fits(); raw != nil {
			return raw, left
		}
	}
	if r.Reach != nil {
		addrs, hints := 0, 0
		for len(r.Reach.Ip) > 0 {
			h := r.Reach.Ip[len(r.Reach.Ip)-1]
			if len(h.Addrs) > 0 {
				h.Addrs = h.Addrs[:len(h.Addrs)-1]
				addrs++
			} else {
				r.Reach.Ip = r.Reach.Ip[:len(r.Reach.Ip)-1]
				hints++
			}
			if raw := fits(); raw != nil {
				if addrs > 0 {
					left = append(left, fmt.Sprintf("%d IP addresses", addrs))
				}
				if hints > 0 {
					left = append(left, fmt.Sprintf("%d IP hints", hints))
				}
				return raw, left
			}
		}
	}
	return nil, nil
}

// radioConfigured reports whether the daemon runs a Meshtastic radio
// (connected or not).
func (n *Node) radioConfigured() bool { return n.net != nil && n.net.radio != nil }

// radioNode is our radio's node number, or 0 (no radio, or not connected
// yet).
func (n *Node) radioNode() uint32 {
	if n.net == nil {
		return 0
	}
	return n.net.radio.myNode()
}

// sendRequest hands a persisted request to the sink and records the
// attempt. Call it without writeMu held.
func (n *Node) sendRequest(ctx context.Context, k identity.PublicKey, r *store.OutRequest) error {
	err := n.deliver(ctx, DeliveryTarget{Kind: TargetFirstContact, Key: k, Layout: r.Layout, ContactHint: r.ContactHint,
		MeshNode: r.MeshNode}, r.Frames)
	switch {
	case errors.Is(err, ErrNoSink):
		n.log.Debug("request queued; no transport attached", "buddy", k.KeyID())
		return err
	case errors.Is(err, errRequestHeld):
		// Not an attempt: its next mesh send isn't due yet.
		n.log.Debug("request held for its mesh backoff", "buddy", k.KeyID())
		return err
	}
	var msg string
	if err != nil {
		msg = err.Error()
		n.log.Warn("sending buddy request", "buddy", k.KeyID(), "err", err)
	}
	if rerr := n.store.RecordRequestAttempt(context.WithoutCancel(ctx), r.ID, n.now(), msg); rerr != nil {
		n.log.Error("recording a request attempt", "err", rerr)
	}
	return err
}

// RedeliverRequests resends every unanswered request still inside the
// acceptance window, and marks older ones failed (their timestamp would be
// rejected: a new request is needed). It returns how many it handed to the
// sink.
func (n *Node) RedeliverRequests(ctx context.Context) (int, error) {
	rs, err := n.store.UnansweredRequests(ctx)
	if err != nil {
		return 0, err
	}
	sent := 0
	for _, r := range rs {
		b, err := n.store.Buddy(ctx, r.BuddyID)
		if err != nil {
			continue
		}
		if n.now().Sub(frame.TimeOf(r.SentTS)) > frame.MaxAge-time.Hour {
			if _, err := n.store.SetRequestsState(ctx, r.BuddyID, store.RequestFailed); err != nil {
				return sent, err
			}
			continue
		}
		if b.State != store.PendingOut {
			continue
		}
		if err := n.sendRequest(ctx, b.Key, r); err == nil {
			sent++
		} else if errors.Is(err, ErrNoSink) {
			return sent, nil
		}
	}
	return sent, nil
}

// ---- receiving requests

// handleFirstContact takes one FIRST_CONTACT frame: rate limit, trial
// decryption, dedup and reassembly, then the request itself.
func (n *Node) handleFirstContact(ctx context.Context, transport, kind string, b []byte) (frame.Result, error) {
	c := &n.fcStats
	c.frames.Add(1)
	if !n.limiter.allow(transport, n.now()) {
		c.rateLimited.Add(1)
		return frame.Result{}, ErrRateLimited
	}
	res, err := n.fcRecv.Accept(b)
	n.met.accepted(kind, transport, res.Status, err)
	out := frame.Result{Status: res.Status, Have: res.Have}
	if err != nil {
		c.dropped.Add(1)
		return out, err
	}
	switch res.Status {
	case frame.Duplicate:
		// Never answered, on any route (spec/wire.md §11.5 step 5).
		c.duplicates.Add(1)
		return out, nil
	case frame.Partial:
		return out, nil
	}
	m := res.Message
	out.Conv = m.Sender
	if m.Inner.Type != frame.BuddyRequest {
		c.wrongType.Add(1)
		return out, fmt.Errorf("%w (%v)", ErrNotRequest, m.Inner.Type)
	}
	msg, err := body.Unmarshal(frame.BuddyRequest, m.Inner.Body)
	if err != nil {
		c.dropped.Add(1)
		return out, err
	}
	return out, n.receiveRequest(ctx, transport, m.Sender, m.Inner, msg.(*pb.BuddyRequest))
}

// receiveRequest records an authenticated BUDDY_REQUEST from k.
func (n *Node) receiveRequest(ctx context.Context, transport string, k identity.PublicKey, in frame.Inner, req *pb.BuddyRequest) error {
	c := &n.fcStats
	if k == n.Identity() {
		return fmt.Errorf("%w: request from ourselves", ErrInvalid)
	}
	var rk *identity.PublicKey
	if raw := req.GetRecoveryKey(); len(raw) != 0 {
		if pk, err := identity.ParsePublicKey(raw); err == nil && identity.CheckRecoveryKey(k, pk) == nil {
			rk = &pk
		} else {
			n.log.Warn("request carries an unpinnable recovery key; ignoring it", "from", k.KeyID())
		}
	}

	n.writeMu.Lock()
	prev, err := n.store.BuddyByKey(ctx, k)
	if err == nil && prev.State == store.Blocked {
		n.writeMu.Unlock()
		c.blocked.Add(1)
		n.log.Debug("dropping request from a blocked key", "from", k.KeyID())
		return fmt.Errorf("%w: %s", ErrBlocked, k.KeyID())
	} else if errors.Is(err, store.ErrNotFound) {
		// A new requester. Keys cost nothing, so bound how many strangers
		// can wait at once; the rate limit alone would let the list grow
		// by tens of thousands a day.
		waiting, err := n.store.CountBuddies(ctx, store.PendingIn)
		if err != nil {
			n.writeMu.Unlock()
			return err
		}
		if waiting >= n.maxPendingIn() {
			n.writeMu.Unlock()
			c.overflow.Add(1)
			n.log.Warn("too many buddy requests waiting; dropping one from a new key", "waiting", waiting)
			return fmt.Errorf("%w: %d requests already waiting", ErrTooManyRequests, waiting)
		}
	} else if err != nil {
		n.writeMu.Unlock()
		return err
	}
	now := n.now()
	b, created, err := n.store.RecordRequest(ctx, k, "", store.ReceivedRequest{
		DisplayName: req.GetDisplayName(), Greeting: req.GetGreeting(), SentTS: in.Time, At: now,
		Transport: transport, RecoveryKey: rk,
	})
	if err != nil {
		n.writeMu.Unlock()
		return err
	}
	if created {
		c.requests.Add(1)
	} else {
		c.merged.Add(1)
	}
	if !created && rk != nil && b.RecoveryKey != nil && *b.RecoveryKey != *rk {
		n.met.keyChanges.Inc()
		n.log.Warn("request carries a different recovery key than the pinned one; keeping the pinned one", "from", k.KeyID())
	}
	name := req.GetDisplayName()
	if err := n.updatePeer(ctx, b, store.PeerUpdate{DisplayName: &name}, req.GetReach(), now); err != nil {
		n.writeMu.Unlock()
		return err
	}
	// Crossed requests: we asked them too, so this is their acceptance.
	crossed := b.State == store.PendingOut
	var acc *pendingAccept
	if crossed {
		if acc, err = n.acceptLocked(ctx, b); err != nil {
			n.writeMu.Unlock()
			return err
		}
		b = acc.buddy
	}
	det := n.detailsOrNil(ctx, b)
	kind := EventBuddyChanged
	if created {
		kind = EventBuddyAdded
	}
	n.events.publish(Event{Kind: kind, Buddy: &b, HandleCheck: n.handleCheckOrNil(ctx, b), Details: det})
	n.events.publish(Event{Kind: EventBuddyRequest, Buddy: &b, HandleCheck: n.handleCheckOrNil(ctx, b), Details: det})
	n.writeMu.Unlock()
	n.log.Info("buddy request received", "from", k.KeyID(), "new", created, "crossed", crossed, "transport", transport)
	if acc != nil {
		n.sendAccept(ctx, acc)
	}
	return nil
}

// updatePeer stores what a buddy told us, taking a REACH only if it is
// still valid (design §7.1). Caller holds writeMu.
func (n *Node) updatePeer(ctx context.Context, b store.Buddy, u store.PeerUpdate, r *pb.Reach, now time.Time) error {
	if r != nil && r.GetExpiresAt() > frame.Timestamp(now) {
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(r)
		if err != nil {
			return err
		}
		u.Reach, u.ReachSeq, u.ReachExpires = raw, r.GetSeq(), r.GetExpiresAt()
	}
	_, err := n.store.UpdatePeer(ctx, b.ID, u, now)
	return err
}

// peerReach is a buddy's stored REACH if it is still valid, else nil.
func (n *Node) peerReach(ctx context.Context, id int64) *pb.Reach {
	p, err := n.store.Peer(ctx, id)
	if err != nil || p.Reach == nil || p.ReachExpires <= frame.Timestamp(n.now()) {
		return nil
	}
	var r pb.Reach
	if proto.Unmarshal(p.Reach, &r) != nil {
		return nil
	}
	return &r
}

// ---- accepting

// pendingAccept is a BUDDY_ACCEPT sealed and queued, to hand to the sink
// once the locks are released.
type pendingAccept struct {
	buddy store.Buddy
	out   *store.Outgoing
	reach *pb.Reach
}

// AcceptBuddy accepts a pending_in buddy's request (design §5.4): the
// buddy becomes accepted, its frames are recognized from now on, and a
// BUDDY_ACCEPT with our presence key, recovery key and reachability is
// sealed, queued and handed to the transports. On an accepted buddy it
// sends BUDDY_ACCEPT again (for a buddy who lost it). A pending_out buddy
// fails with ErrNotPending, a blocked one with ErrBlocked.
func (n *Node) AcceptBuddy(ctx context.Context, sel string) (store.Buddy, error) {
	n.writeMu.Lock()
	b, err := n.FindBuddy(ctx, sel)
	if err != nil {
		n.writeMu.Unlock()
		return b, err
	}
	switch b.State {
	case store.Blocked:
		n.writeMu.Unlock()
		return b, fmt.Errorf("%w: %s", ErrBlocked, b.Key.KeyID())
	case store.PendingOut:
		n.writeMu.Unlock()
		return b, fmt.Errorf("%w: we asked %s; waiting for them to accept", ErrNotPending, b.Key.KeyID())
	}
	acc, err := n.acceptLocked(ctx, b)
	if err != nil {
		n.writeMu.Unlock()
		return b, err
	}
	b = acc.buddy
	n.events.publish(Event{Kind: EventBuddyChanged, Buddy: &b, HandleCheck: n.handleCheckOrNil(ctx, b), Details: n.detailsOrNil(ctx, b)})
	n.writeMu.Unlock()
	n.log.Info("buddy accepted", "buddy", b.Key.KeyID())
	n.sendAccept(ctx, acc)
	return b, nil
}

// acceptLocked makes b accepted, registers its inbound key and seals our
// BUDDY_ACCEPT into the outbox. Caller holds writeMu, publishes events and
// then calls sendAccept.
func (n *Node) acceptLocked(ctx context.Context, b store.Buddy) (*pendingAccept, error) {
	if _, err := n.pair(b.Key); err != nil {
		return nil, err
	}
	if b.State != store.Accepted {
		if err := n.store.SetBuddyState(ctx, b.ID, store.Accepted); err != nil {
			return nil, err
		}
		b.State = store.Accepted
		if _, err := n.store.SetRequestsState(ctx, b.ID, store.RequestAnswered); err != nil {
			return nil, err
		}
	}
	if err := n.trackBuddy(b); err != nil {
		return nil, err
	}
	pk, err := n.presenceKey(ctx)
	if err != nil {
		return nil, err
	}
	seal, err := n.acceptSealer(pk)
	if err != nil {
		return nil, err
	}
	// The newest BUDDY_ACCEPT supersedes any still queued: only the latest
	// presence key and REACH matter.
	out, err := n.store.EnqueueReplacing(ctx, b.ID, func(seq uint64) (*frame.Sealed, frame.ContentType, error) { return seal(b, seq) })
	if err != nil {
		return nil, err
	}
	return &pendingAccept{buddy: b, out: out, reach: n.peerReach(ctx, b.ID)}, nil
}

// acceptSealer builds our BUDDY_ACCEPT with presence key pk (and our
// recovery key, display name, REACH and CAPS), and returns a function that
// seals it to a buddy once the store gives it a seq: ack requested, in the
// mesh layout if it fits.
func (n *Node) acceptSealer(pk []byte) (store.BuddySealFunc, error) {
	// The beacon key goes with the presence key (spec/wire.md §12.4): a
	// buddy verifies our mesh beacons with it.
	bk, err := frame.BeaconKey(n.id, pk)
	if err != nil {
		return nil, err
	}
	acc := &pb.BuddyAccept{PresenceKey: pk, BeaconKey: bk[:], RecoveryKey: n.recoveryKeyBytes(), DisplayName: n.cfg.DisplayName,
		Reach: n.ourReach(), Caps: caps()}
	_, raw, err := body.Marshal(acc)
	if err != nil {
		return nil, err
	}
	return func(b store.Buddy, seq uint64) (*frame.Sealed, frame.ContentType, error) {
		p, err := n.pair(b.Key)
		if err != nil {
			return nil, 0, err
		}
		k := frame.NewConvKey(p.Send)
		now := n.now()
		in := frame.Inner{Type: frame.BuddyAccept, Flags: frame.FlagAckRequested, Time: frame.Timestamp(now), Seq: seq, Body: raw}
		inner := in.Marshal()
		l := frame.LayoutMesh
		if len(inner) > l.MaxInner() {
			l = frame.LayoutIP
		}
		s, err := frame.Seal(k, k.Tag(frame.Day(now)), l, inner)
		return s, frame.BuddyAccept, err
	}, nil
}

// sendAccept hands a queued BUDDY_ACCEPT to the sink, or with a network to
// the router, which retries it until acked. Call it without writeMu held.
func (n *Node) sendAccept(ctx context.Context, a *pendingAccept) {
	if n.net != nil {
		n.net.accepted(a.buddy, a.reach)
		return
	}
	err := n.deliver(ctx, DeliveryTarget{Kind: TargetBuddy, Key: a.buddy.Key, Layout: a.out.Layout, Reach: a.reach}, a.out.Frames)
	switch {
	case errors.Is(err, ErrNoSink):
		n.log.Debug("accept queued; no transport attached", "buddy", a.buddy.Key.KeyID())
	case err != nil:
		n.log.Warn("sending buddy accept", "buddy", a.buddy.Key.KeyID(), "err", err)
	default:
		if err := n.store.RecordAttempt(context.WithoutCancel(ctx), a.out.ID, n.now()); err != nil {
			n.log.Error("recording a send attempt", "err", err)
		}
	}
}

// receiveAccept handles an authenticated BUDDY_ACCEPT from buddy k.
func (n *Node) receiveAccept(ctx context.Context, k identity.PublicKey, in frame.Inner) error {
	msg, err := body.Unmarshal(frame.BuddyAccept, in.Body)
	if err != nil {
		return err
	}
	acc := msg.(*pb.BuddyAccept)
	n.writeMu.Lock()
	b, err := n.store.BuddyByKey(ctx, k)
	if err != nil {
		n.writeMu.Unlock()
		return err
	}
	switch b.State {
	case store.PendingOut, store.Accepted:
	default:
		// Not in the keyring, so this can't happen; be safe anyway.
		n.writeMu.Unlock()
		return fmt.Errorf("%w: BUDDY_ACCEPT from a %s buddy", ErrNotPending, b.State)
	}
	if raw := acc.GetRecoveryKey(); len(raw) != 0 {
		pk, err := identity.ParsePublicKey(raw)
		if err == nil {
			err = identity.CheckRecoveryKey(k, pk)
		}
		switch {
		case err != nil:
			n.log.Warn("accept carries an unpinnable recovery key; ignoring it", "from", k.KeyID(), "err", err)
		case b.RecoveryKey == nil:
			if _, err := n.store.SetBuddyRecoveryKey(ctx, b.ID, pk); err != nil {
				n.writeMu.Unlock()
				return err
			}
			b.RecoveryKey = &pk
		case *b.RecoveryKey != pk:
			n.met.keyChanges.Inc()
			n.log.Warn("accept carries a different recovery key than the pinned one; keeping the pinned one", "from", k.KeyID())
		}
	}
	now := n.now()
	name := acc.GetDisplayName()
	var capsRaw []byte
	if acc.Caps != nil {
		capsRaw, _ = proto.MarshalOptions{Deterministic: true}.Marshal(acc.Caps)
	}
	// From an accepted buddy this is an update: after they removed or
	// blocked someone, it carries their rotated presence key, with the
	// beacon key that goes with it. The old pair is kept for opening
	// beacons only, for PresenceKeyOverlap.
	var beaconKey []byte
	if bk := acc.GetBeaconKey(); len(bk) != 0 {
		beaconKey = bk // body.Unmarshal checked it (spec/wire.md §4.2)
	}
	u := store.PeerUpdate{DisplayName: &name, PresenceKey: acc.GetPresenceKey(), BeaconKey: beaconKey,
		PresenceOverlap: PresenceKeyOverlap, Caps: capsRaw, AcceptedAt: now}
	if err := n.updatePeer(ctx, b, u, acc.GetReach(), now); err != nil {
		n.writeMu.Unlock()
		return err
	}
	n.bcn.keysChanged()
	var reply *pendingAccept
	if b.State == store.PendingOut {
		// They accepted our request. Answer once with our own accept, so
		// they get our presence key and reachability.
		if reply, err = n.acceptLocked(ctx, b); err != nil {
			n.writeMu.Unlock()
			return err
		}
		b = reply.buddy
		n.log.Info("buddy accepted our request", "buddy", k.KeyID())
	}
	n.events.publish(Event{Kind: EventBuddyChanged, Buddy: &b, HandleCheck: n.handleCheckOrNil(ctx, b), Details: n.detailsOrNil(ctx, b)})
	n.writeMu.Unlock()
	if reply != nil {
		n.sendAccept(ctx, reply)
	}
	return nil
}

// ---- declining and blocking

// DeclineBuddy declines a pending_in buddy's request: the record is
// deleted and nothing is sent. A later request shows up afresh; BlockBuddy
// stops that.
func (n *Node) DeclineBuddy(ctx context.Context, sel string) (store.Buddy, error) {
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	b, err := n.FindBuddy(ctx, sel)
	if err != nil {
		return b, err
	}
	if b.State != store.PendingIn {
		return b, fmt.Errorf("%w: %s is %s", ErrNotPending, b.Key.KeyID(), b.State)
	}
	det := n.detailsOrNil(ctx, b)
	if err := n.store.DeleteBuddy(ctx, b.ID); err != nil {
		return b, err
	}
	n.untrackBuddy(b.Key)
	if n.net != nil {
		n.net.forget(b)
	}
	n.log.Info("buddy request declined", "buddy", b.Key.KeyID())
	n.events.publish(Event{Kind: EventBuddyRemoved, Buddy: &b, Details: det})
	return b, nil
}

// BlockBuddy blocks a buddy in any state (design §7.5): their DATA frames
// are no longer recognized, so they're dropped before any processing, their
// requests are dropped, nothing more is sent to them, and our unanswered
// requests to them are abandoned. Blocking an accepted buddy also rotates
// our presence key, as removing one does (RemoveBuddy). The state they were
// in is kept, for UnblockBuddy.
func (n *Node) BlockBuddy(ctx context.Context, sel string) (store.Buddy, error) {
	n.writeMu.Lock()
	b, err := n.FindBuddy(ctx, sel)
	if err != nil {
		n.writeMu.Unlock()
		return b, err
	}
	if b.State == store.Blocked {
		n.writeMu.Unlock()
		return b, nil
	}
	rotate := b.State == store.Accepted // only they hold our presence key
	if _, err := n.store.BlockBuddy(ctx, b.ID, rotate); err != nil {
		n.writeMu.Unlock()
		return b, err
	}
	b.State = store.Blocked
	n.untrackBuddy(b.Key)
	if n.net != nil {
		n.net.forget(b)
	}
	n.revokeDeliveryTokens(ctx, b)
	if err := n.failQueued(ctx, b); err != nil {
		n.writeMu.Unlock()
		return b, err
	}
	accs := n.rotateAfterLeaving(ctx, rotate)
	n.log.Info("buddy blocked", "buddy", b.Key.KeyID())
	n.events.publish(Event{Kind: EventBuddyChanged, Buddy: &b, HandleCheck: n.handleCheckOrNil(ctx, b), Details: n.detailsOrNil(ctx, b)})
	n.writeMu.Unlock()
	n.dispatchAccepts(ctx, accs)
	return b, nil
}

// rotateAfterLeaving rotates our presence key if rotate is set (a buddy who
// held it was just removed or blocked). The change itself is already
// stored, so a failure is only logged: the rotation-due mark it left makes
// the daemon rotate when it next opens. Caller holds writeMu.
func (n *Node) rotateAfterLeaving(ctx context.Context, rotate bool) []*pendingAccept {
	if !rotate {
		return nil
	}
	accs, err := n.rotatePresenceLocked(context.WithoutCancel(ctx))
	if err != nil {
		n.log.Error("rotating the presence key failed; it is retried when the daemon next starts", "err", err)
	}
	return accs
}

// UnblockBuddy returns a blocked buddy to the state it was blocked from:
//
//   - accepted: their frames are recognized and their presence tracked
//     again, and they're sent a BUDDY_ACCEPT with our current presence key
//     (rotated when they were blocked) and reachability, as AcceptBuddy
//     does.
//   - pending_out: their BUDDY_ACCEPT is recognized again. Our requests to
//     them were abandoned when they were blocked; ResendRequest asks again.
//   - pending_in: their request waits for an answer again.
//
// Messages that blocking failed stay failed: send them again if wanted. A
// buddy blocked before the daemon recorded the state (store migration 0006)
// returns to pending_in, so nothing is shared with them until accepted.
// ErrNotBlocked for a buddy that isn't blocked.
func (n *Node) UnblockBuddy(ctx context.Context, sel string) (store.Buddy, error) {
	n.writeMu.Lock()
	b, err := n.FindBuddy(ctx, sel)
	if err != nil {
		n.writeMu.Unlock()
		return b, err
	}
	if b.State != store.Blocked {
		n.writeMu.Unlock()
		return b, fmt.Errorf("%w: %s is %s", ErrNotBlocked, b.Key.KeyID(), b.State)
	}
	to := b.BlockedFrom
	if to == "" {
		to = store.PendingIn
	}
	var acc *pendingAccept
	if to == store.Accepted {
		if acc, err = n.acceptLocked(ctx, b); err != nil {
			n.writeMu.Unlock()
			return b, err
		}
		b = acc.buddy
	} else {
		if err := n.store.SetBuddyState(ctx, b.ID, to); err != nil {
			n.writeMu.Unlock()
			return b, err
		}
		b.State = to
		if err := n.trackBuddy(b); err != nil {
			n.writeMu.Unlock()
			return b, err
		}
	}
	b.BlockedFrom = ""
	n.log.Info("buddy unblocked", "buddy", b.Key.KeyID(), "state", b.State)
	n.events.publish(Event{Kind: EventBuddyChanged, Buddy: &b, HandleCheck: n.handleCheckOrNil(ctx, b), Details: n.detailsOrNil(ctx, b)})
	n.writeMu.Unlock()
	if acc != nil {
		n.sendAccept(ctx, acc)
	}
	return b, nil
}

// ResendRequest asks a pending_out buddy again, for a request that went
// unanswered or expired (RedeliverRequests gives up on requests older than
// the acceptance window). A fresh BUDDY_REQUEST is sealed, with a new
// ephemeral key and msg_id: a first contact is sealed once, and its frames
// are never sealed again, so asking again is a new, unlinkable request. It
// is stored in place of the unanswered ones, which are abandoned and never
// sent again, then handed to the transports, like AddBuddyWith's. It goes
// where the latest request went (its contact hint and mesh node), else to
// the verified handle's inbox hint, else wherever the transports can find
// the key. Being new, it goes by mesh at once, whatever backoff the
// abandoned ones were in (docs/mesh.md, "Buddy requests").
//
// Other states fail: pending_in and accepted with ErrNotPending, blocked
// with ErrBlocked.
func (n *Node) ResendRequest(ctx context.Context, sel, greeting string) (AddedBuddy, error) {
	if err := body.Validate(&pb.BuddyRequest{Greeting: greeting}); err != nil {
		return AddedBuddy{}, fmt.Errorf("%w: greeting: %v", ErrInvalid, err)
	}
	b, err := n.FindBuddy(ctx, sel)
	if err != nil {
		return AddedBuddy{}, err
	}
	if err := resendable(b); err != nil {
		return AddedBuddy{Buddy: b}, err
	}
	var contact string
	var meshNode uint32
	if r, err := n.store.LatestRequest(ctx, b.ID); err == nil {
		contact, meshNode = r.ContactHint, r.MeshNode
	} else if !errors.Is(err, store.ErrNotFound) {
		return AddedBuddy{}, err
	}
	check := n.handleCheckOrNil(ctx, b)
	if contact == "" && check != nil && check.InboxHint != "" {
		if a, err := ma.NewMultiaddr(check.InboxHint); err == nil {
			contact = a.String()
		}
	}
	req, err := n.sealRequest(b.Key, greeting, contact, meshNode)
	if err != nil {
		return AddedBuddy{}, err
	}

	n.writeMu.Lock()
	// The buddy may have changed while we sealed.
	if b, err = n.store.Buddy(ctx, b.ID); errors.Is(err, store.ErrNotFound) {
		n.writeMu.Unlock()
		return AddedBuddy{}, fmt.Errorf("%w: %q", ErrUnknownBuddy, sel)
	} else if err != nil {
		n.writeMu.Unlock()
		return AddedBuddy{}, err
	}
	if err := resendable(b); err != nil {
		n.writeMu.Unlock()
		return AddedBuddy{Buddy: b}, err
	}
	if err := n.store.ReplaceRequest(ctx, b.ID, req); err != nil {
		n.writeMu.Unlock()
		return AddedBuddy{}, err
	}
	n.log.Info("buddy request sealed again", "buddy", b.Key.KeyID(), "contact_hint", contact != "",
		"layout", req.Layout, "fragments", len(req.Frames))
	n.events.publish(Event{Kind: EventBuddyChanged, Buddy: &b, HandleCheck: check, Details: n.detailsOrNil(ctx, b)})
	n.writeMu.Unlock()

	sendErr := n.sendRequest(ctx, b.Key, req)
	shown := *req
	shown.Frames = nil
	if cur, err := n.store.LatestRequest(ctx, b.ID); err == nil {
		shown = *cur
	}
	return AddedBuddy{Buddy: b, Check: check, Request: &shown, RequestErr: sendErr}, nil
}

// resendable says why b's request can't be sent again, or nil.
func resendable(b store.Buddy) error {
	switch b.State {
	case store.PendingOut:
		return nil
	case store.Blocked:
		return fmt.Errorf("%w: %s", ErrBlocked, b.Key.KeyID())
	}
	return fmt.Errorf("%w: %s is %s; only a pending_out buddy's request can be sent again", ErrNotPending, b.Key.KeyID(), b.State)
}

// SetBuddyLabels changes a buddy's petname and/or group; nil leaves one as
// it is, and "" clears a petname or resets the group to "Buddies".
func (n *Node) SetBuddyLabels(ctx context.Context, sel string, petname, group *string) (store.Buddy, error) {
	if petname != nil {
		if err := checkLabel("petname", *petname); err != nil {
			return store.Buddy{}, err
		}
	}
	if group != nil {
		if err := checkLabel("group", *group); err != nil {
			return store.Buddy{}, err
		}
	}
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	b, err := n.FindBuddy(ctx, sel)
	if err != nil {
		return b, err
	}
	if petname != nil {
		b.Petname = *petname
	}
	if group != nil {
		b.Group = *group
		if b.Group == "" {
			b.Group = "Buddies"
		}
	}
	if err := n.store.SetBuddyLabels(ctx, b.ID, b.Petname, b.Group); err != nil {
		return b, err
	}
	n.events.publish(Event{Kind: EventBuddyChanged, Buddy: &b, HandleCheck: n.handleCheckOrNil(ctx, b), Details: n.detailsOrNil(ctx, b)})
	return b, nil
}

// ---- details for clients

// BuddyDetails is what the buddy list shows beyond the store.Buddy row.
type BuddyDetails struct {
	// Request is the request they sent us, if any (merged).
	Request *store.InRequest
	// OfferedName is the display name they gave in their latest request or
	// accept: their own claim, unverified.
	OfferedName string
	// OutRequest is our latest request to them (without frames), if any.
	OutRequest *store.OutRequest
	// HasPresenceKey says their BUDDY_ACCEPT gave us their presence key.
	HasPresenceKey bool
}

// Details returns a buddy's details.
func (n *Node) Details(ctx context.Context, b store.Buddy) (*BuddyDetails, error) {
	d := &BuddyDetails{}
	if r, err := n.store.Request(ctx, b.ID); err == nil {
		d.Request = &r
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if p, err := n.store.Peer(ctx, b.ID); err == nil {
		d.OfferedName, d.HasPresenceKey = p.DisplayName, p.PresenceKey != nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if r, err := n.store.LatestRequest(ctx, b.ID); err == nil {
		d.OutRequest = r
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	return d, nil
}

// BuddyEntry is a buddy with what the buddy list shows about it.
type BuddyEntry struct {
	Buddy   store.Buddy
	Check   *store.HandleCheck // nil if the buddy has no handle or it was never checked
	Details *BuddyDetails
}

// BuddyList is the whole buddy list, by group then name, with each buddy's
// handle check state and details: what Buddies, HandleCheck and Details
// give one buddy at a time, read with a fixed number of queries (five)
// however long the list is.
func (n *Node) BuddyList(ctx context.Context) ([]BuddyEntry, error) {
	bs, err := n.store.Buddies(ctx)
	if err != nil {
		return nil, err
	}
	checks, err := n.store.HandleChecks(ctx)
	if err != nil {
		return nil, err
	}
	in, err := n.store.RequestsIn(ctx)
	if err != nil {
		return nil, err
	}
	peers, err := n.store.Peers(ctx)
	if err != nil {
		return nil, err
	}
	outs, err := n.store.LatestRequests(ctx)
	if err != nil {
		return nil, err
	}
	list := make([]BuddyEntry, len(bs))
	for i, b := range bs {
		e := BuddyEntry{Buddy: b, Details: &BuddyDetails{OutRequest: outs[b.ID]}}
		if c, ok := checks[b.ID]; ok && b.Handle != "" {
			e.Check = &c
		}
		if r, ok := in[b.ID]; ok {
			e.Details.Request = &r
		}
		if p, ok := peers[b.ID]; ok {
			e.Details.OfferedName, e.Details.HasPresenceKey = p.DisplayName, p.PresenceKey != nil
		}
		list[i] = e
	}
	return list, nil
}

// detailsOrNil is Details for event payloads: failures are logged.
func (n *Node) detailsOrNil(ctx context.Context, b store.Buddy) *BuddyDetails {
	d, err := n.Details(ctx, b)
	if err != nil {
		n.log.Warn("reading buddy details", "buddy", b.Key.KeyID(), "err", err)
	}
	return d
}

// Peer returns what buddy b told us about themselves, or store.ErrNotFound.
func (n *Node) Peer(ctx context.Context, b store.Buddy) (store.Peer, error) {
	return n.store.Peer(ctx, b.ID)
}
