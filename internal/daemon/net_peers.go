package daemon

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	lpeer "github.com/libp2p/go-libp2p/core/peer"

	"github.com/aghman/openaim/internal/body"
	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/identity"
	"github.com/aghman/openaim/internal/presence"
	"github.com/aghman/openaim/internal/router"
	"github.com/aghman/openaim/internal/store"
	"github.com/aghman/openaim/internal/transport/ip"
	pb "github.com/aghman/openaim/internal/wirepb"
)

// Which buddy a libp2p peer belongs to is decided only from authenticated
// frame content (design §7.1): a fresh frame from the buddy over a session
// with the peer, or the buddy's REACH or rendezvous record naming it. The
// sessions themselves know nothing about buddies.
//
// For each accepted buddy we keep (ip.Sessions.Keep) a session with the
// peer we last heard them on, so a relay reset reconnects at once and
// presence doesn't flap; it is dropped when they go offline or move to a
// new peer ID.

// handleFrame is handleFrameVia for frames handed in locally (HandleFrameFrom),
// acked as if they came over IP.
func (n *Node) handleFrame(ctx context.Context, transport string, from lpeer.ID, b []byte) (frame.Result, error) {
	return n.handleFrameVia(ctx, transport, from, router.ViaIP, b)
}

// handleFrameVia is the one inbound path: HandleFrameFrom, and every frame
// from the network and the radio. from is the sending peer over IP, or ""
// (always, for the mesh: a radio's sender is unauthenticated, so it is
// never a reachability hint); via is how the frame arrived, which decides
// how the router acks it (design §8.8).
func (n *Node) handleFrameVia(ctx context.Context, transport string, from lpeer.ID, via router.Arrival, b []byte) (frame.Result, error) {
	kind := frameKindLabel(b)
	n.met.framesIn.With(kind, transportLabel(transport)).Inc()
	if len(b) > 0 && b[0]>>5 == frame.Version {
		switch frame.Kind(b[0] & 0x1F) {
		case frame.KindFirstContact, frame.KindFirstContactIP:
			return n.handleFirstContact(ctx, transport, kind, b)
		}
	}
	res, err := n.recv.Accept(b)
	n.met.accepted(kind, transport, res.Status, err)
	if err != nil {
		return res, err
	}
	k := res.Conv.(identity.PublicKey)
	s := n.net
	var id int64
	if s != nil {
		if id, err = s.idOf(ctx, k); err != nil {
			return res, err // removed meanwhile
		}
		if from != "" && res.Status != frame.Duplicate {
			s.heard(id, k, from)
		}
	}
	if res.Status != frame.Delivered {
		if s != nil {
			s.rt.Received(ctx, id, res, via) // ACK what we hold
		}
		return res, nil
	}
	live := false // proof of life: fresh, over the mesh
	if s != nil && via != router.ViaIP {
		live = s.meshHeardLive(k, res.Message.Inner)
	}
	handled, err := n.receiveMessage(ctx, k, id, res.Message, live)
	if s != nil && handled {
		// After the message is stored: an ACK means "kept", and the router
		// applies ACK bodies itself.
		s.rt.Received(ctx, id, res, via)
	}
	return res, err
}

// receiveMessage handles a delivered DATA message from buddy k (store ID
// id when the network runs). It reports whether the message was dealt with
// for good, so it may be acked: false means a local failure (the store),
// and the sender's retry gets another chance. live says the message is
// proof the buddy is there now (meshHeardLive).
func (n *Node) receiveMessage(ctx context.Context, k identity.PublicKey, id int64, m *frame.Message, live bool) (bool, error) {
	switch m.Inner.Type {
	case frame.IM:
		return n.receiveIM(ctx, k, m)
	case frame.BuddyAccept:
		err := n.receiveAccept(ctx, k, m.Inner)
		if s := n.net; s != nil && err == nil {
			if msg, uerr := body.Unmarshal(frame.BuddyAccept, m.Inner.Body); uerr == nil {
				if r := msg.(*pb.BuddyAccept).GetReach(); r != nil {
					s.updateReach(id, k, r)
				}
			}
		}
		return err == nil || errors.Is(err, body.ErrInvalid) || errors.Is(err, ErrNotPending), err
	case frame.BuddyRequest:
		n.fcStats.dataRequests.Add(1)
		n.log.Warn("dropping BUDDY_REQUEST in a DATA frame", "buddy", k.KeyID())
		return true, ErrRequestInData
	}
	if s := n.net; s != nil {
		return s.receiveControl(ctx, k, id, m, live)
	}
	n.log.Debug("dropping unhandled content type", "buddy", k.KeyID(), "type", m.Inner.Type)
	return true, nil
}

// receiveIM stores a delivered IM and tells clients.
func (n *Node) receiveIM(ctx context.Context, k identity.PublicKey, m *frame.Message) (bool, error) {
	if _, err := body.IMText(m.Inner.Body); err != nil {
		return true, err
	}
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	bd, err := n.store.BuddyByKey(ctx, k)
	if err != nil {
		return false, err
	}
	at := n.now()
	fresh, err := n.store.SaveIncoming(ctx, bd.ID, m, at)
	if err != nil {
		return false, err
	}
	if fresh {
		msg := incomingMessage(k, m.MsgID, m.Inner, time.UnixMilli(at.UnixMilli()))
		n.events.publish(Event{Kind: EventMessageReceived, Message: &msg})
	}
	return true, nil
}

// receiveControl handles the content types that only matter with a
// network: presence, away messages, profile requests and REACH. ACKs are
// applied by the router (Received). A PRESENCE in a live message (fresh,
// over the mesh) is applied as a beacon's is (ReceivedLive): radio-only,
// with no sessions, it would otherwise start a door-close grace.
func (s *netState) receiveControl(_ context.Context, k identity.PublicKey, id int64, m *frame.Message, live bool) (bool, error) {
	ct := m.Inner.Type
	switch ct {
	case frame.Ack:
		return true, nil
	case frame.Presence, frame.AwayMsg, frame.ProfileReq, frame.Reach:
	default:
		s.log.Debug("dropping unhandled content type", "buddy", k.KeyID(), "type", ct)
		return true, nil
	}
	msg, err := body.Unmarshal(ct, m.Inner.Body)
	if err != nil {
		return true, err
	}
	switch v := msg.(type) {
	case *pb.Presence:
		// my_mesh_node is an authenticated mesh hint (design §7.1), whatever
		// the tracker makes of the state.
		if merr := s.rch.UpdateMesh(id, router.FromPresence, router.MeshHintFromPresence(v, m.Inner, 0), s.n.now()); merr != nil &&
			!errors.Is(merr, router.ErrStaleHint) {
			s.log.Debug("ignoring PRESENCE's mesh hint", "buddy", k.KeyID(), "err", merr)
		}
		if live {
			err = s.pres.ReceivedLive(k, presence.StampOf(m.Inner), v)
		} else {
			err = s.pres.Received(k, presence.StampOf(m.Inner), v)
		}
	case *pb.AwayMsg:
		err = s.pres.ReceivedAwayMsg(k, v)
	case *pb.ProfileReq:
		if v.GetAwayMsg() {
			var reply *pb.AwayMsg
			if reply, err = s.pres.AwayReply(k); err == nil {
				s.sendLater(id, k, reply)
			}
		}
	case *pb.Reach:
		s.updateReach(id, k, v)
		s.n.writeMu.Lock()
		if b, berr := s.n.store.Buddy(s.ctx, id); berr == nil {
			err = s.n.updatePeer(s.ctx, b, store.PeerUpdate{}, v, s.n.now())
		}
		s.n.writeMu.Unlock()
	}
	switch {
	case err == nil, errors.Is(err, presence.ErrStale), errors.Is(err, presence.ErrNotAccepted), errors.Is(err, presence.ErrClosed):
		return true, nil
	case errors.Is(err, body.ErrInvalid):
		return true, err
	}
	return false, err
}

// heard records a fresh authenticated frame from buddy (id, k) over a
// session with p.
func (s *netState) heard(id int64, k identity.PublicKey, p lpeer.ID) {
	s.rch.Heard(id, p, s.n.now())
	s.attribute(id, k, p, true)
	s.mu.Lock()
	if l := s.lookups[id]; l != nil {
		l.backoff = s.o.LookupMin // live: no lookups needed now
	}
	s.mu.Unlock()
}

// attribute records that peer p belongs to buddy (id, k). live means we
// just heard them on it: for an accepted buddy it becomes the peer we keep
// a session with. If a session with p is up, presence is told.
//
// A peer that stops being attributed to a buddy (the oldest of theirs
// beyond maxPeersPerBuddy, never the one kept, or p, if it was another
// buddy's) may still have a session up, and the session event loop goes by
// peerOf: its Down would never reach presence for that buddy. So presence
// is told it is down for them now (unattributed).
//
// Every peer peerOf names a buddy for is among the buddy's peers, and so is
// the one kept for them: a peer leaves peerOf for a buddy only as it leaves
// their peers (here or in forget) or moves to another buddy, and the kept
// one is never trimmed (openaim-nxb.71).
func (s *netState) attribute(id int64, k identity.PublicKey, p lpeer.ID, live bool) {
	if p == "" || !s.ip() {
		return
	}
	_, accepted := s.pres.Buddy(k)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	prev, moved := s.peerOf[p]
	moved = moved && prev != k
	s.peerOf[p] = k
	var keep bool
	var drop lpeer.ID
	if live && accepted && s.kept[k] != p {
		drop, keep = s.kept[k], true
		s.kept[k] = p
	}
	var evicted []lpeer.ID
	ps := s.peers[k]
	if i := slices.Index(ps, p); i != 0 {
		if i > 0 {
			ps = slices.Delete(ps, i, i+1)
		}
		ps = slices.Insert(ps, 0, p)
		// The oldest go, but never the one we keep (p, if kept above):
		// pushed off k's peers it would stay k's in peerOf, and once no
		// longer kept nothing would unattribute it (openaim-nxb.71).
		for len(ps) > maxPeersPerBuddy {
			j := len(ps) - 1
			if ps[j] == s.kept[k] {
				j--
			}
			old := ps[j]
			ps = slices.Delete(ps, j, j+1)
			if s.peerOf[old] == k {
				delete(s.peerOf, old)
				evicted = append(evicted, old)
			}
		}
		s.peers[k] = ps
	}
	s.mu.Unlock()
	if keep {
		ai := lpeer.AddrInfo{ID: p}
		if r, ok := s.rch.IPRoute(id, s.n.now()); ok && r.Peer == p {
			ai.Addrs = r.Addrs
		}
		if err := s.sess.Keep(ai); err != nil && !errors.Is(err, ip.ErrSessionsClosed) {
			s.log.Debug("keeping a session", "buddy", k.KeyID(), "peer", p, "err", err)
		}
		if drop != "" {
			s.sess.Drop(drop)
		}
	}
	// p first: with a session up on p, presence doesn't see the buddy's
	// last session go down (and start the grace) in between.
	s.sessionUpIfUp(k, p)
	s.unattributed(k, evicted...)
	if moved {
		s.unattributed(prev, p)
	}
}

// unattributed tells presence that the sessions with ps, if it has them as
// up for buddy k, are down for k: peerOf no longer names k for them, so the
// session event loop would never tell presence when they go down. Ordered
// with the loop and sessionUpIfUp by sessPresMu; a peer that peerOf names
// k for again by then is left alone. A real Down that comes later for one
// of them is harmless: the loop gives it to whichever buddy peerOf names
// then, if any, and presence ignores a Down for a session it doesn't have.
func (s *netState) unattributed(k identity.PublicKey, ps ...lpeer.ID) {
	if len(ps) == 0 {
		return
	}
	s.sessPresMu.Lock()
	defer s.sessPresMu.Unlock()
	for _, p := range ps {
		s.mu.Lock()
		ours := s.peerOf[p] == k
		s.mu.Unlock()
		if !ours {
			s.pres.SessionDown(k, string(p))
		}
	}
}

// sessionUpIfUp tells presence that a session with p, attributed to buddy
// k, is up, if it is up now.
//
// "Is it up? Then tell presence" must not interleave with the session event
// loop (openaim-nxb.64). Unordered, a Down could be handled between the
// check and the tell: presence would apply that SessionDown (or ignore it,
// for a peer it didn't know yet), then the late SessionUp, and go on
// thinking a dead session is up. So both run under sessPresMu, which the
// loop holds while it tells presence about an event. ip.Sessions changes a
// session's state before it emits the event for the change (both under the
// session's lock), so:
//   - if we see it up, any Down after our check is handled by the loop
//     after our SessionUp, and peerOf names k by then, so it reaches
//     presence;
//   - if we see it down, we tell nothing, and the Up that brings it back
//     comes after our check: the loop handles it with peerOf naming k.
func (s *netState) sessionUpIfUp(k identity.PublicKey, p lpeer.ID) {
	s.sessPresMu.Lock()
	defer s.sessPresMu.Unlock()
	s.mu.Lock()
	ours := s.peerOf[p] == k // what the loop goes by
	s.mu.Unlock()
	if !ours {
		return
	}
	if ps, ok := s.sess.Peer(p); ok && ps.Up {
		if h := s.onSessionChecked.Load(); h != nil {
			(*h)(p)
		}
		s.pres.SessionUp(k, string(p))
	}
}

// sessionEventLoop feeds session Up/Down events to the reach table and,
// for attributed peers, to presence.
//
// ip.Sessions drops events when its queue is full (counted in
// SessionStats.EventDrops), and a dropped Down would leave presence with a
// dead session up and no door-close grace ever started (openaim-nxb.67).
// So when the count has risen, the loop resyncs with the sessions as they
// are (resyncSessions). It waits until the queue is empty: every event
// still to come was then emitted after the drops, so it is newer than what
// was lost, and handling it after the resync can't undo it. The count is
// read before the queue's length, so that a drop it includes was made with
// the queue full, and everything in the queue then has been taken by the
// time it is empty. A drop after the read makes the next check resync again.
func (s *netState) sessionEventLoop() {
	defer s.wg.Done()
	relayed := map[lpeer.ID]bool{} // sessions up, and whether over a relay
	var synced uint64              // the EventDrops count last resynced after
	events := s.sess.Events()
	for e := range events {
		if h := s.onSessionEvent.Load(); h != nil {
			(*h)(e)
		}
		s.handleSessionEvent(e, relayed)
		if d := s.sess.Stats().EventDrops; d != synced && len(events) == 0 {
			s.log.Info("session events were dropped; resyncing", "dropped", d-synced)
			s.resyncSessions(relayed)
			synced = d
		}
	}
}

// resyncSessions brings what the loop has learned from session events (the
// reach table, upSince, relayed, presence) back in line with the sessions
// that are up now, after events were dropped: a Down or an Up is made up
// for each session the loop has wrong, and presence is resynced.
func (s *netState) resyncSessions(relayed map[lpeer.ID]bool) {
	now := time.Now()
	up := map[lpeer.ID]ip.PeerSession{}
	for _, ps := range s.sess.Peers() {
		if ps.Up {
			up[ps.Peer] = ps
		}
	}
	for p := range relayed {
		if _, ok := up[p]; !ok {
			s.handleSessionEvent(ip.SessionEvent{Peer: p, Reason: "resync", At: now}, relayed)
		}
	}
	for p, ps := range up {
		if r, ok := relayed[p]; !ok || r != ps.Relayed {
			s.handleSessionEvent(ip.SessionEvent{Peer: p, Up: true, Path: ps.Path, Relayed: ps.Relayed, Reason: "resync", At: now}, relayed)
		}
	}
	s.resyncPresence()
}

// resyncPresence makes the sessions presence has as up for each accepted
// buddy the ones that are: up now, with a peer attributed to the buddy
// (peerOf, what tellPresence goes by). Ordered with tellPresence and
// sessionUpIfUp by sessPresMu.
func (s *netState) resyncPresence() {
	s.sessPresMu.Lock()
	defer s.sessPresMu.Unlock()
	up := map[lpeer.ID]bool{}
	for _, ps := range s.sess.Peers() {
		if ps.Up {
			up[ps.Peer] = true
		}
	}
	s.mu.Lock()
	owner := maps.Clone(s.peerOf)
	s.mu.Unlock()
	have := s.pres.SessionPeers()
	for k, ps := range have {
		for _, p := range ps {
			if id := lpeer.ID(p); !up[id] {
				s.sessionDownLocked(k, p)
			} else if owner[id] != k {
				s.pres.SessionDown(k, p)
			}
		}
	}
	for p, k := range owner {
		if ps, accepted := have[k]; accepted && up[p] && !slices.Contains(ps, string(p)) {
			s.pres.SessionUp(k, string(p))
		}
	}
}

// handleSessionEvent applies one session event, taken from the queue or
// made up by resyncSessions. relayed is the loop's: the sessions it has as
// up, and whether over a relay.
func (s *netState) handleSessionEvent(e ip.SessionEvent, relayed map[lpeer.ID]bool) {
	s.mu.Lock()
	if !e.Up {
		delete(s.upSince, e.Peer)
	} else if _, was := s.upSince[e.Peer]; !was {
		s.upSince[e.Peer] = e.At
	}
	s.mu.Unlock()
	if e.Up {
		relayed[e.Peer] = e.Relayed
		if e.Relayed {
			s.met.sessionUps.With("relay").Inc()
		} else {
			s.met.sessionUps.With("direct").Inc()
		}
		s.rch.SessionUp(e.Peer)
	} else {
		if r, up := relayed[e.Peer]; up {
			if r {
				s.met.relayResets.Inc()
			}
			delete(relayed, e.Peer)
		}
		s.rch.SessionDown(e.Peer)
	}
	s.tellPresence(e)
	s.routesMayHaveChanged() // up, down, or a relay ↔ direct migration
}

// tellPresence tells presence about a session event, if its peer is
// attributed to a buddy. Ordered with sessionUpIfUp: see there.
func (s *netState) tellPresence(e ip.SessionEvent) {
	s.sessPresMu.Lock()
	defer s.sessPresMu.Unlock()
	s.mu.Lock()
	k, ok := s.peerOf[e.Peer]
	s.mu.Unlock()
	switch {
	case !ok:
	case e.Up:
		s.pres.SessionUp(k, string(e.Peer))
	default:
		s.sessionDownLocked(k, string(e.Peer))
	}
}

// sessionDownLocked tells presence that the session with peer p, which it
// may have as up for buddy k, went down. If that was k's last session and
// k is shown present, IP to them is lost, so a beacon tells them by radio
// that we're still here (beacons.ipLost: rate-limited, and nothing without
// a radio). Whichever side dropped off IP, k lost us too and starts the
// door-close grace for us; our beacon, heard on their radio, ends it.
// s.sessPresMu must be held.
func (s *netState) sessionDownLocked(k identity.PublicKey, p string) {
	before, _ := s.pres.Buddy(k)
	s.pres.SessionDown(k, p)
	if !before.Connected || before.State == presence.Offline || s.ctx.Err() != nil {
		return
	}
	if st, ok := s.pres.Buddy(k); ok && !st.Connected {
		s.n.bcn.ipLost()
	}
}

// ---- buddy list changes

// accepted is called once a buddy is accepted (by us or by them), and on
// every BUDDY_ACCEPT we send: publish for them, track their presence, look
// them up, and send our queued BUDDY_ACCEPT (the router has it in the
// outbox) along r, their REACH, if no better route is known.
func (s *netState) accepted(b store.Buddy, r *pb.Reach) {
	s.remember(b.ID, b.Key)
	if r != nil {
		s.updateReach(b.ID, b.Key, r)
	}
	if p, err := s.n.pair(b.Key); err == nil {
		s.setPair(p)
	}
	if err := s.pres.AddBuddy(b.Key); err != nil && !errors.Is(err, presence.ErrClosed) {
		s.log.Warn("tracking presence", "buddy", b.Key.KeyID(), "err", err)
	}
	now := s.n.now()
	s.mu.Lock()
	if s.lookups[b.ID] == nil {
		s.lookups[b.ID] = &lookupState{key: b.Key, next: now, backoff: s.o.LookupMin}
	}
	peers := slices.Clone(s.peers[b.Key])
	s.mu.Unlock()
	if route, ok := s.rch.IPRoute(b.ID, now); ok && route.Live {
		s.attribute(b.ID, b.Key, route.Peer, true)
	}
	for _, p := range peers {
		s.sessionUpIfUp(b.Key, p)
	}
	s.rt.Kick(b.ID)
	// They are about to look us up: our record for them shouldn't wait
	// for the publisher's spread.
	s.hurry(b.Key)
	s.wakeLookups()
}

// forget drops everything the network holds about a buddy that was removed,
// declined or blocked: nothing more is sent to them or published for them.
func (s *netState) forget(b store.Buddy) {
	s.rt.Forget(b.ID)
	s.rch.Forget(b.ID)
	if s.ip() {
		s.pub.RemovePair(b.Key)
	}
	if err := s.pres.RemoveBuddy(b.Key); err != nil && !errors.Is(err, presence.ErrClosed) {
		s.log.Warn("untracking presence", "buddy", b.Key.KeyID(), "err", err)
	}
	s.mu.Lock()
	kept := s.kept[b.Key]
	delete(s.kept, b.Key)
	for _, p := range s.peers[b.Key] {
		if s.peerOf[p] == b.Key {
			delete(s.peerOf, p)
		}
	}
	delete(s.peers, b.Key)
	delete(s.lookups, b.ID)
	delete(s.routes, b.ID)
	delete(s.ids, b.Key)
	delete(s.keys, b.ID)
	s.mu.Unlock()
	if kept != "" {
		s.sess.Drop(kept)
	}
}

// wentOffline is called when a buddy is shown offline: stop keeping a
// session with them, and look for them again soon.
func (s *netState) wentOffline(k identity.PublicKey) {
	s.mu.Lock()
	kept := s.kept[k]
	delete(s.kept, k)
	for _, l := range s.lookups {
		if l.key == k {
			l.backoff = s.o.LookupMin
			l.next = s.n.now().Add(s.o.LookupMin)
		}
	}
	s.mu.Unlock()
	if kept != "" {
		s.sess.Drop(kept)
	}
	s.wakeLookups()
}

// liveRoute reports whether the buddy has a route from a live session.
func (s *netState) liveRoute(id int64) bool {
	r, ok := s.rch.IPRoute(id, s.n.now())
	return ok && r.Live
}

// queued tells the router about a newly queued message, and looks the buddy
// up first if we have no live session with them (design §7.2); our record
// for them goes out without the publisher's spread, so their lookup of us
// finds it too.
func (s *netState) queued(id int64) {
	s.rt.Kick(id)
	if !s.liveRoute(id) {
		if k, err := s.keyOf(s.ctx, id); err == nil {
			s.hurry(k)
		}
		s.lookupSoon(id)
	}
}

// routeOf is the buddy's current route, for tests and status.
func (s *netState) routeOf(id int64) (router.Route, bool) { return s.rch.IPRoute(id, s.n.now()) }
