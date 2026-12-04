package daemon

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aghman/openaim/internal/body"
	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/identity"
	"github.com/aghman/openaim/internal/store"
)

// Direction says which way a message went.
type Direction int

const (
	Incoming Direction = iota + 1
	Outgoing
)

// Message is an IM in a conversation, either way.
type Message struct {
	MsgID      frame.MsgID
	Buddy      identity.PublicKey
	Direction  Direction
	Text       string
	SentAt     time.Time      // the inner timestamp (whole seconds)
	ReceivedAt time.Time      // incoming: when we delivered it
	State      store.OutState // outgoing: delivery state
	Seq        uint64
	// Outgoing only: how often the router sent it, and which of its
	// FragCount fragments the buddy acked.
	Attempts  int
	AckedMask uint16
	FragCount int
	// Route is the route an outgoing message's latest send took: "direct",
	// "relay", "mesh", or "" (not sent, or unknown).
	Route string
	// IPOnly: an outgoing message too long for the mesh, sealed in the IP
	// layout (design §8.3). It never goes on the mesh, so with only a mesh
	// route it waits for an IP route.
	IPOnly bool
}

// SendLayout is the layout IMs are sealed in when they fit it. Mesh frames
// fit every route, so a queued IM can go out over IP or radio without being
// sealed again (design §8.3). Whether there is a radio doesn't matter: the
// frames are sealed once and stored, so the layout is fixed when the IM is
// sent, and an IM sealed for the mesh can fall back to it later. Longer IMs
// are sealed in LongLayout.
const SendLayout = frame.LayoutMesh

// LongLayout is the layout of IMs too long for SendLayout: IP only (design
// §8.3). They never go on the mesh; with only a mesh route to the buddy
// they wait for an IP route, and the router says so (Message.IPOnly,
// MessageUpdate.Waiting).
const LongLayout = frame.LayoutIP

// IMCapacity is the most bytes of text an IM sealed with seq carries in
// SendLayout: the layout's capacity less the inner header, whose seq
// varint takes a byte more past 127, 16383, ... A buddy's next IM gets at
// least store.Buddy.SendSeq+1 (other content shares the counter). Longer
// IMs are IP-only (LongLayout).
func IMCapacity(seq uint64) int { return imCapacityIn(SendLayout, seq) }

// imCapacityIn is IMCapacity in layout l.
func imCapacityIn(l frame.Layout, seq uint64) int {
	return l.MaxInner() - len(frame.Inner{Type: frame.IM, Seq: seq}.Marshal())
}

// Route is how a session with a buddy is up right now.
type Route int

const (
	RouteNone     Route = iota // no session up
	RouteIPDirect              // an IP session over a direct connection
	RouteIPRelay               // an IP session through a circuit relay
)

// BuddyRoute is b's route now: the IP session the router would use, if it
// is up, and whether it runs through a relay. RouteNone offline.
//
// Changes are published as buddy_changed, with Event.Route set.
func (n *Node) BuddyRoute(b store.Buddy) Route {
	if n.net == nil {
		return RouteNone
	}
	return n.net.buddyRoute(b.ID)
}

// SendIM checks text, seals it once as an IM to the buddy, and queues it
// (design §8.2). The seq is allocated in the same transaction that stores the
// frames. Blocked buddies can't be messaged. With a network the router sends
// it (looking the buddy up first if no session with them is live) and
// retries until it is acked; without one it stays queued.
func (n *Node) SendIM(ctx context.Context, sel, text string) (Message, error) {
	if _, err := body.IMText([]byte(text)); err != nil {
		return Message{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	b, err := n.FindBuddy(ctx, sel)
	if err != nil {
		return Message{}, err
	}
	if b.State == store.Blocked {
		return Message{}, fmt.Errorf("%w: %s", ErrBlocked, b.Key.KeyID())
	}
	p, err := n.pair(b.Key)
	if err != nil {
		return Message{}, err
	}
	k := frame.NewConvKey(p.Send)

	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	var sentAt time.Time
	usedSeq := b.SendSeq + 1
	out, err := n.store.Enqueue(ctx, b.ID, func(seq uint64) (*frame.Sealed, frame.ContentType, error) {
		sentAt, usedSeq = n.now(), seq
		in := frame.Inner{Type: frame.IM, Flags: frame.FlagAckRequested, Time: frame.Timestamp(sentAt), Seq: seq, Body: []byte(text)}
		l := SendLayout
		if len(text) > IMCapacity(seq) {
			l = LongLayout // too long for the mesh: IP only
		}
		s, err := frame.Seal(k, k.Tag(frame.Day(sentAt)), l, in.Marshal())
		return s, frame.IM, err
	})
	if errors.Is(err, frame.ErrTooLarge) {
		return Message{}, fmt.Errorf("%w: IM of %d bytes is too long to send (at most %d)",
			ErrInvalid, len(text), imCapacityIn(LongLayout, usedSeq))
	} else if errors.Is(err, store.ErrNotFound) {
		return Message{}, fmt.Errorf("%w: %s", ErrUnknownBuddy, b.Key.KeyID()) // removed meanwhile
	} else if err != nil {
		return Message{}, err
	}
	m := Message{MsgID: out.MsgID, Buddy: b.Key, Direction: Outgoing, Text: text,
		SentAt: frame.TimeOf(frame.Timestamp(sentAt)), State: out.State, Seq: out.Seq, FragCount: len(out.Frames),
		IPOnly: out.Layout == frame.LayoutIP}
	n.log.Debug("IM queued", "buddy", b.Key.KeyID(), "msg_id", out.MsgID, "frames", len(out.Frames), "layout", out.Layout)
	n.events.publish(Event{Kind: EventMessageQueued, Message: &m})
	if s := n.net; s != nil {
		s.queued(b.ID)
		if err := n.Activity(n.now()); err != nil {
			n.log.Debug("reporting activity", "err", err)
		}
	}
	return m, nil
}

// Pending lists a buddy's queued messages, oldest first, with their sealed
// frames: what the router will (re)send.
func (n *Node) Pending(ctx context.Context, sel string) ([]*store.Outgoing, error) {
	b, err := n.FindBuddy(ctx, sel)
	if err != nil {
		return nil, err
	}
	return n.store.Pending(ctx, b.ID)
}

// MaxHistory bounds History's limit.
const MaxHistory = 1000

// History returns up to limit of the most recent IMs with a buddy, both
// directions, oldest first. Outgoing IMs are read back by opening our own
// sealed frames, since only the frames are stored.
func (n *Node) History(ctx context.Context, sel string, limit int) ([]Message, error) {
	if limit <= 0 || limit > MaxHistory {
		return nil, fmt.Errorf("%w: limit %d (1–%d)", ErrInvalid, limit, MaxHistory)
	}
	b, err := n.FindBuddy(ctx, sel)
	if err != nil {
		return nil, err
	}
	entries, err := n.store.Conversation(ctx, b.ID, frame.IM, limit)
	if err != nil {
		return nil, err
	}
	p, err := n.pair(b.Key)
	if err != nil {
		return nil, err
	}
	sendKey := frame.NewConvKey(p.Send)

	// Entries come in the order they entered the store (a counter shared
	// by both directions), so the order is total and stable.
	msgs := make([]Message, 0, len(entries))
	for _, e := range entries {
		if m := e.In; m != nil {
			msgs = append(msgs, incomingMessage(b.Key, m.MsgID, m.Inner, m.ReceivedAt))
			continue
		}
		o := e.Out
		inner, err := openSealed(sendKey, o.Frames)
		if err != nil {
			// Our own frames failing to open means local corruption.
			n.log.Error("can't read back a sent message", "buddy", b.Key.KeyID(), "msg_id", o.MsgID, "err", err)
			continue
		}
		msgs = append(msgs, outgoingMessage(b.Key, o, inner))
	}
	return msgs, nil
}

func incomingMessage(k identity.PublicKey, id frame.MsgID, in frame.Inner, at time.Time) Message {
	return Message{MsgID: id, Buddy: k, Direction: Incoming, Text: string(in.Body),
		SentAt: frame.TimeOf(in.Time), ReceivedAt: at, Seq: in.Seq}
}

// outgoingMessage is a message we sealed, from its outbox entry and opened
// inner payload.
func outgoingMessage(k identity.PublicKey, o *store.Outgoing, inner frame.Inner) Message {
	return Message{MsgID: o.MsgID, Buddy: k, Direction: Outgoing, Text: string(inner.Body),
		SentAt: frame.TimeOf(inner.Time), State: o.State, Seq: inner.Seq,
		Attempts: o.Attempts, AckedMask: o.AckedMask, FragCount: len(o.Frames),
		Route: o.SentRoute, IPOnly: o.Layout == frame.LayoutIP}
}

// openSealed decrypts a message we sealed, from its stored frames.
func openSealed(k frame.ConvKey, frames [][]byte) (frame.Inner, error) {
	var inner []byte
	for i, f := range frames {
		h, err := frame.ParseHeader(f)
		if err != nil {
			return frame.Inner{}, err
		}
		if h.Index != i || h.Count != len(frames) {
			return frame.Inner{}, fmt.Errorf("%w: fragment %d/%d stored at %d of %d", frame.ErrMalformed, h.Index, h.Count, i, len(frames))
		}
		pt, err := frame.OpenFragment(k, h, f)
		if err != nil {
			return frame.Inner{}, err
		}
		inner = append(inner, pt...)
	}
	return frame.ParseInner(inner)
}

// HandleFrame is HandleFrameFrom with no transport name: every caller
// without one shares a first-contact rate limit.
func (n *Node) HandleFrame(ctx context.Context, b []byte) (frame.Result, error) {
	return n.HandleFrameFrom(ctx, "", b)
}

// HandleFrameFrom takes one inbound frame from a transport (named for the
// per-transport first-contact rate limit). Errors mean the frame was
// dropped. Frames from the network take the same path (handleFrame).
//
//   - DATA frames are authenticated, deduplicated and reassembled. Complete
//     IMs go to the history (message_received), BUDDY_ACCEPTs complete a
//     request (requests.go), and BUDDY_REQUESTs are dropped: they are valid
//     only in first contacts. Frames from blocked and pending_in buddies
//     aren't recognized at all. With a network, PRESENCE, AWAY_MSG,
//     PROFILE_REQ and REACH are handled too (net_peers.go), and the router
//     acks what we keep and applies the buddy's ACKs.
//   - FIRST_CONTACT frames are rate-limited per transport, then tried,
//     deduplicated and reassembled; a complete BUDDY_REQUEST is recorded
//     (requests.go) and never answered automatically. For these, the
//     Result has Status and Have, and Conv is the sender once delivered.
func (n *Node) HandleFrameFrom(ctx context.Context, transport string, b []byte) (frame.Result, error) {
	return n.handleFrame(ctx, transport, "", b)
}

// failQueued gives up on everything queued for a buddy (blocked: nothing
// more is sent to them), telling clients about the IMs. Caller holds
// writeMu.
func (n *Node) failQueued(ctx context.Context, b store.Buddy) error {
	ms, err := n.store.PendingMeta(ctx, b.ID)
	if err != nil {
		return err
	}
	for _, m := range ms {
		if err := n.store.MarkFailed(ctx, m.ID); err != nil {
			return err
		}
		if m.ContentType == frame.IM {
			n.events.publish(Event{Kind: EventMessageUpdated, Update: &MessageUpdate{MsgID: m.MsgID, Buddy: b.Key,
				State: DeliveryFailed, AckedMask: m.AckedMask, FragCount: m.FragCount, Attempts: m.Attempts}})
		}
	}
	return nil
}
