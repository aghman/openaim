package daemon

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/aghman/openaim/internal/airtime"
	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/metrics"
)

// Buddy requests (FIRST_CONTACT frames, spec/wire.md §11) on the network
// and the radio. docs/mesh.md ("Buddy requests") has the policy:
//
//   - IP first: a request goes to its contact hint (or the target's REACH)
//     over IP when it has one. Radio-only (NetworkOptions.NoIP) IP is never
//     tried.
//   - The mesh when IP can't take it: with a radio connected, a mesh-layout
//     request with no IP target, or whose IP send failed, goes by mesh: as
//     a DM to the invite's mesh node if it named one, else as a broadcast
//     on the OpenAIM channel. Never both. The DM goes without want_ack, so
//     the recipient's radio sends nothing back before the user accepts
//     (design §7.5).
//   - Mesh sends of one request back off: the first goes at once, the next
//     after RedeliverInterval, then twice as long each time up to
//     RequestMeshMaxGap. IP retries are not limited.
//   - IP-layout requests never go on the mesh.
//
// Every mesh send is released by the airtime governor as IM traffic.

const (
	// RequestMeshMaxGap caps the gap between two mesh sends of one
	// unanswered request: about four a day once it has gone unanswered for
	// a few hours, instead of one per RedeliverInterval.
	RequestMeshMaxGap = 6 * time.Hour
	// requestMeshTimeout bounds one mesh send of a request, waiting for
	// airtime included.
	requestMeshTimeout = 10 * time.Minute
	// maxMeshRequests bounds the mesh backoff table. A request beyond it
	// pushes out the entry whose next send is soonest, which loses least:
	// that request then goes at its next redelivery.
	maxMeshRequests = 256
)

// errFirstContactNoIP: radio-only, a request goes only by mesh; one that
// can't (IP-only, or the radio is down) stays queued and is resent
// (RedeliverRequests).
var errFirstContactNoIP = errors.New("daemon: running radio-only, and the request can't go by mesh now; it stays queued")

// errRequestHeld: a request went nowhere this time, not as a failure: it
// has no IP target, and its next mesh send isn't due yet.
var errRequestHeld = errors.New("daemon: request held: its next mesh send isn't due yet")

// deliverFirstContact is Deliver for a first contact.
func (s *netState) deliverFirstContact(to DeliveryTarget, frames [][]byte) error {
	ai, ipErr := firstContactAddr(to)
	if !s.ip() {
		ipErr = errFirstContactNoIP
	}
	// Publish for the buddy we asked, so they find us once they accept.
	if p, err := s.n.pair(to.Key); err == nil {
		s.setPair(p)
	}
	rs := s.radio
	mesh := rs != nil && to.Layout == frame.LayoutMesh && len(frames) > 0 && rs.Available()
	var key string
	if mesh {
		key = requestKey(frames[0])
	}
	due := mesh && rs.reqs.due(key, s.n.now())
	switch {
	case ipErr == nil:
	case due:
		s.log.Debug("no IP target for the request; sending it by mesh", "to", to.Key.KeyID(), "err", ipErr)
	case mesh:
		return errRequestHeld
	default:
		return ipErr
	}
	frames = slices.Clone(frames)
	if !s.goBackground(func(ctx context.Context) {
		if ipErr == nil {
			ictx, cancel := context.WithTimeout(ctx, oneOffTimeout)
			err := s.sess.Send(ictx, ai, frames)
			cancel()
			switch {
			case err == nil, ctx.Err() != nil:
				return
			case due:
				s.log.Info("request delivery over IP failed; sending it by mesh", "to", to.Key.KeyID(), "peer", ai.ID, "err", err)
			default:
				s.log.Info("delivery failed; it will be retried", "to", to.Key.KeyID(), "kind", to.Kind, "peer", ai.ID, "err", err)
				return
			}
		}
		rs.sendRequest(ctx, key, to, frames)
	}) {
		return errors.New("daemon: network busy or stopping")
	}
	return nil
}

// requestKey names a first contact for the mesh backoff: its fragment 0's
// e ‖ msg_id (spec/wire.md §11.1), the same for every send of one sealed
// request and different for a request sealed again.
func requestKey(f []byte) string {
	if len(f) < 41 {
		return string(f)
	}
	return string(f[1:41])
}

// sendRequest sends a request's frames by mesh, if its backoff allows: a DM
// to to.MeshNode, else a broadcast.
func (rs *radioState) sendRequest(ctx context.Context, key string, to DeliveryTarget, frames [][]byte) {
	if !rs.reqs.take(key, rs.s.n.now(), rs.s.o.RedeliverInterval) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, requestMeshTimeout)
	defer cancel()
	how := "broadcast"
	var err error
	if to.MeshNode != 0 {
		how = "dm"
		err = rs.sendDMNoAck(ctx, to.MeshNode, frames)
	} else {
		err = rs.Broadcast(ctx, frames)
	}
	if err != nil {
		rs.log.Info("sending a buddy request by mesh failed; it will be retried", "to", to.Key.KeyID(), "how", how, "err", err)
		return
	}
	rs.requestsOut.Add(1)
	rs.log.Info("buddy request sent by mesh", "to", to.Key.KeyID(), "how", how, "mesh_node", nodeID(to.MeshNode),
		"fragments", len(frames))
}

// sendDMNoAck sends frames as DMs to node without the firmware's want_ack,
// each released by the airtime governor as IM traffic (its size counting
// the PKC overhead): nothing comes back from the recipient's radio.
func (rs *radioState) sendDMNoAck(ctx context.Context, node uint32, frames [][]byte) error {
	g := rs.governor()
	if g == nil {
		return errNoRadio
	}
	for _, f := range frames {
		err := g.Submit(ctx, airtime.Item{Class: airtime.IM, Size: len(f) + airtime.PKCOverhead, Send: func(sctx context.Context) error {
			r := rs.current()
			if r == nil {
				return errNoRadio
			}
			return rs.sent(r.SendDMNoAck(sctx, node, f))
		}})
		if err != nil {
			return err
		}
	}
	return nil
}

// meshRequests is the mesh backoff of unanswered requests, by requestKey.
// It lives in memory: after a restart each request may go by mesh once at
// once.
type meshRequests struct {
	mu sync.Mutex
	m  map[string]*meshBackoff
}

type meshBackoff struct {
	next time.Time
	gap  time.Duration
}

// due reports whether the request's next mesh send may go at now.
func (q *meshRequests) due(key string, now time.Time) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	b := q.m[key]
	return b == nil || !now.Before(b.next)
}

// take claims a mesh send of the request at now, if one is due, and puts
// the next one base later for its first send, else twice the last gap (at
// most RequestMeshMaxGap).
func (q *meshRequests) take(key string, now time.Time, base time.Duration) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.m == nil {
		q.m = map[string]*meshBackoff{}
	}
	b := q.m[key]
	switch {
	case b != nil && now.Before(b.next):
		return false
	case b != nil:
		b.gap = min(2*b.gap, RequestMeshMaxGap)
	default:
		if len(q.m) >= maxMeshRequests {
			q.evictLocked()
		}
		b = &meshBackoff{gap: min(max(base, time.Second), RequestMeshMaxGap)}
		q.m[key] = b
	}
	b.next = now.Add(b.gap)
	return true
}

// evictLocked drops the entry whose next send is soonest.
func (q *meshRequests) evictLocked() {
	var soon string
	var at time.Time
	for k, b := range q.m {
		if soon == "" || b.next.Before(at) {
			soon, at = k, b.next
		}
	}
	delete(q.m, soon)
}

// registerRequestMetrics adds the mesh request counter.
func (rs *radioState) registerRequestMetrics(r *metrics.Registry) {
	r.CounterFunc("openaim_mesh_requests_sent_total", "Buddy requests (first contacts) sent by mesh, DM or broadcast.",
		rs.requestsOut.Load)
}
