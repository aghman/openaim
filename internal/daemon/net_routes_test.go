package daemon

import (
	"testing"
	"time"

	"github.com/aghman/openaim/internal/daemon/nettest"
	"github.com/aghman/openaim/internal/identity"
)

// routeOf matches the buddy_changed published when buddy k's route became r.
func routeOf(k identity.PublicKey, r Route) func(Event) bool {
	return func(e Event) bool {
		return e.Kind == EventBuddyChanged && e.Buddy.Key == k && e.Route != nil && *e.Route == r
	}
}

// routeEvents are the route-change events for buddy k from index from on.
func routeEvents(d *netDaemon, from int, k identity.PublicKey) []Route {
	var rs []Route
	for _, e := range d.eventsSince(from) {
		if e.Kind == EventBuddyChanged && e.Buddy.Key == k && e.Route != nil {
			rs = append(rs, *e.Route)
		}
	}
	return rs
}

// TestNetworkRouteEvents: a session with a buddy coming up over a relay,
// and going down when they leave, are published as buddy_changed with the
// new route, once per change however many session events there are.
func TestNetworkRouteEvents(t *testing.T) {
	r := nettest.StartRelay(t, nil)
	a, b := newNetDaemon(t, "alice", r), newNetDaemon(t, "bob", r)
	ia := a.mark()
	befriend(t, a, b)
	bk := b.Identity()
	a.waitEvent(ia, "b's route: relay", routeOf(bk, RouteIPRelay))
	if got := a.BuddyRoute(mustBuddy(t, a.Node, bk)); got != RouteIPRelay {
		t.Fatalf("BuddyRoute %v", got)
	}

	// Nothing changed: recomputing publishes nothing.
	time.Sleep(200 * time.Millisecond)
	im := a.mark()
	for range 50 {
		a.net.routesMayHaveChanged()
	}
	time.Sleep(300 * time.Millisecond)
	if rs := routeEvents(a, im, bk); len(rs) != 0 {
		t.Errorf("route events without a change: %v", rs)
	}

	// b leaves: the session goes down and the route with it.
	b.stop()
	a.waitEvent(im, "b's route: none", routeOf(bk, RouteNone))

	// Never the same route twice in a row.
	rs := routeEvents(a, ia, bk)
	for i := 1; i < len(rs); i++ {
		if rs[i] == rs[i-1] {
			t.Errorf("route %v published twice in a row: %v", rs[i], rs)
		}
	}
	if rs[0] == RouteNone {
		t.Errorf("first route event is none: %v", rs)
	}
}
