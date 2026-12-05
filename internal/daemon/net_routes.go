package daemon

import (
	"errors"
	"maps"
	"slices"

	"github.com/aghman/openaim/internal/store"
)

// Route changes (openaim-nxb.60): a buddy's Route (BuddyRoute) moves when a
// session with their route's peer comes up, goes down or migrates between
// a relay and a direct connection, or when the route moves to another
// peer. Clients show it, so each change is published as buddy_changed with
// the new route. Changes are collected and the routes recomputed by
// routeLoop, which publishes only buddies whose route actually changed: a
// burst of session events for one peer is at most one event per buddy.

// buddyRoute is buddy id's route now: RouteNone, always, radio-only.
func (s *netState) buddyRoute(id int64) Route {
	if !s.ip() {
		return RouteNone
	}
	r, ok := s.rch.IPRoute(id, s.n.now())
	if !ok {
		return RouteNone
	}
	ps, ok := s.sess.Peer(r.Peer)
	switch {
	case !ok || !ps.Up:
		return RouteNone
	case ps.Relayed:
		return RouteIPRelay
	}
	return RouteIPDirect
}

// routesMayHaveChanged asks routeLoop to recompute buddy ids' routes; no
// ids means every buddy's. It doesn't block.
func (s *netState) routesMayHaveChanged(ids ...int64) {
	s.mu.Lock()
	if len(ids) == 0 {
		s.routeAll = true
	}
	for _, id := range ids {
		s.routeDirty[id] = struct{}{}
	}
	s.mu.Unlock()
	select {
	case s.routeKick <- struct{}{}:
	default:
	}
}

// routeLoop publishes buddy_changed for buddies whose route changed.
func (s *netState) routeLoop() {
	defer s.wg.Done()
	for {
		select {
		case <-s.routeKick:
		case <-s.ctx.Done():
			return
		}
		s.mu.Lock()
		dirty := s.routeDirty
		s.routeDirty = map[int64]struct{}{}
		if s.routeAll {
			s.routeAll = false
			for id := range s.lookups { // accepted buddies
				dirty[id] = struct{}{}
			}
			for id := range s.routes { // and any with a route shown
				dirty[id] = struct{}{}
			}
		}
		s.mu.Unlock()
		for _, id := range slices.Sorted(maps.Keys(dirty)) {
			s.publishRoute(id)
		}
	}
}

// publishRoute publishes buddy_changed for buddy id if their route differs
// from the one last published (RouteNone if none was).
func (s *netState) publishRoute(id int64) {
	r := s.buddyRoute(id)
	s.mu.Lock()
	prev := s.routes[id]
	if r == prev {
		s.mu.Unlock()
		return
	}
	if r == RouteNone {
		delete(s.routes, id)
	} else {
		s.routes[id] = r
	}
	s.mu.Unlock()
	ctx := s.ctx
	b, err := s.n.store.Buddy(ctx, id)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) && ctx.Err() == nil {
			s.log.Warn("reading a buddy for a route change", "err", err)
		}
		s.mu.Lock()
		delete(s.routes, id)
		s.mu.Unlock()
		return
	}
	s.log.Debug("route changed", "buddy", b.Key.KeyID(), "from", prev, "to", r)
	s.n.events.publish(Event{Kind: EventBuddyChanged, Buddy: &b, Route: &r,
		HandleCheck: s.n.handleCheckOrNil(ctx, b), Details: s.n.detailsOrNil(ctx, b)})
}

// String names the route for logs.
func (r Route) String() string {
	switch r {
	case RouteIPDirect:
		return "direct"
	case RouteIPRelay:
		return "relay"
	}
	return "none"
}
