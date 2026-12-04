package router

import (
	"sync"
	"testing"
	"time"
)

// pathTransport is the fake transport, reporting a settable path.
type pathTransport struct {
	*fakeTransport
	mu   sync.Mutex
	path string
}

func (p *pathTransport) Path(Route) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.path
}

func (p *pathTransport) set(path string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.path = path
}

// Events carry the route the message was actually sent on and its first
// send time, from the store, so an ACK after a restart has them too.
func TestEventRouteAndFirstSent(t *testing.T) {
	var pt *pathTransport
	h := newHarness(t, func(c *Config) {
		if pt == nil {
			pt = &pathTransport{fakeTransport: c.Transport.(*fakeTransport), path: RouteRelay}
		}
		c.Transport = pt
	})
	h.routeUp()
	start := time.UnixMilli(h.clock.Now().UnixMilli())
	m := h.enqueue(10)
	h.settle()
	evs := h.events.all()
	if len(evs) != 1 || evs[0].State != Sent || evs[0].Route != RouteRelay || !evs[0].FirstSent.Equal(start) {
		t.Fatalf("sent events %+v", evs)
	}

	// A retry on a direct connection after a restart: the ACK carries the
	// new route and the first send time.
	h.restart()
	pt.set(RouteDirect)
	h.advance(DefaultAckTimeout*2, 100*time.Millisecond)
	if o := h.outgoing(m.ID); o.Attempts < 2 || o.SentRoute != RouteDirect {
		t.Fatalf("after the retry: %+v", o)
	}
	h.ack(m.MsgID, 1)
	evs = h.events.all()
	last := evs[len(evs)-1]
	if last.State != Acked || last.Route != RouteDirect || !last.FirstSent.Equal(start) {
		t.Fatalf("acked event %+v", last)
	}

	// A path the router doesn't know is recorded as unknown.
	pt.set("carrier pigeon")
	m2 := h.enqueue(10)
	h.settle()
	if o := h.outgoing(m2.ID); o.SentRoute != "" || o.FirstSent.IsZero() {
		t.Fatalf("unknown path: %+v", o)
	}
}
