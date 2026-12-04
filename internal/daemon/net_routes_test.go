package daemon

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/aghman/openaim/internal/daemon/nettest"
	"github.com/aghman/openaim/internal/identity"
	"github.com/aghman/openaim/internal/store"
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

// hurryLog records the buddies netState.hurry is called for.
type hurryLog struct {
	mu   sync.Mutex
	keys []identity.PublicKey
}

func watchHurry(s *netState) *hurryLog {
	l := &hurryLog{}
	f := func(k identity.PublicKey) {
		l.mu.Lock()
		l.keys = append(l.keys, k)
		l.mu.Unlock()
	}
	s.onHurry.Store(&f)
	return l
}

func (l *hurryLog) take() []identity.PublicKey {
	l.mu.Lock()
	defer l.mu.Unlock()
	ks := l.keys
	l.keys = nil
	return ks
}

// TestQueuedHurries: an IM queued for a buddy with no live route hurries
// our rendezvous records for them (their lookup of us shouldn't wait for
// the publisher's spread) before SendIM returns; one for a buddy with a
// live session doesn't.
func TestQueuedHurries(t *testing.T) {
	r := nettest.StartRelay(t, nil)
	a, b := newNetDaemon(t, "alice", r), newNetDaemon(t, "bob", r)

	// A buddy with no route, put straight in the store: the network never
	// tracked them, so no lookup runs for them and only queuing hurries.
	ghost := peer(t, 7).Public()
	if _, err := a.store.AddBuddy(ctx, store.Buddy{Key: ghost, Petname: "ghost", State: store.Accepted}); err != nil {
		t.Fatal(err)
	}
	hl := watchHurry(a.net)
	if _, err := a.SendIM(ctx, "ghost", "anyone there?"); err != nil {
		t.Fatal(err)
	}
	if ks := hl.take(); !slices.Contains(ks, ghost) {
		t.Fatalf("queuing for a buddy without a route hurried %v, want %s", ks, ghost.KeyID())
	}

	// A buddy with a live session: nothing to hurry.
	befriend(t, a, b)
	bk := b.Identity()
	waitUntil(t, "a live route to b", func() bool { return a.net.liveRoute(mustBuddy(t, a.Node, bk).ID) })
	hl.take()
	m, err := a.SendIM(ctx, b.name, "hi b")
	if err != nil {
		t.Fatal(err)
	}
	a.waitEvent(0, "the IM acked", updateOf(m, DeliveryAcked))
	if ks := hl.take(); slices.Contains(ks, bk) {
		t.Fatalf("queuing for a buddy with a live route hurried them: %v", ks)
	}
}
