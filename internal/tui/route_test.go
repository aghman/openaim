package tui

import (
	"strings"
	"testing"

	pb "github.com/aghman/openaim/internal/apipb"
)

func TestBudgetFor(t *testing.T) {
	// No im_capacity_bytes (an older daemon): the mesh defaults.
	if got := budgetFor(&pb.Buddy{}); got != defaultBudget {
		t.Fatalf("default %+v", got)
	}
	at := func(capacity uint32) *pb.Buddy {
		return &pb.Buddy{ImCapacityBytes: capacity, ImFragmentBytes: 166, ImMaxFragments: 4}
	}
	if got := budgetFor(at(657)); got != defaultBudget {
		t.Fatalf("657: %+v", got)
	}
	// Past seq 127 the header takes a byte more, all of it from fragment 0.
	b := budgetFor(at(656))
	if b.first != 158 || b.later != 166 || b.frags != 4 || b.max() != 656 {
		t.Fatalf("656: %+v", b)
	}
	for n, want := range map[int]string{
		0: "158 bytes left (1/4)", 158: "0 bytes left (1/4)", 159: "165 bytes left (2/4)",
		656: "0 bytes left (4/4)", 657: "1 byte over (max 656)",
	} {
		if got := b.counterText(n); got != want {
			t.Errorf("counterText(%d) = %q, want %q", n, got, want)
		}
	}
	// Without the fragment layout, the mesh one is assumed.
	if got := budgetFor(&pb.Buddy{ImCapacityBytes: 656}); got.first != 158 || got.max() != 656 {
		t.Errorf("capacity alone: %+v", got)
	}
	// Nonsense falls back to the defaults.
	for _, bb := range []*pb.Buddy{at(1000), at(10)} {
		if got := budgetFor(bb); got != defaultBudget {
			t.Errorf("budgetFor(%v) = %+v", bb, got)
		}
	}
}

func TestCounterUsesBuddyBudget(t *testing.T) {
	t.Parallel()
	f := fourBuddies()
	for _, b := range f.buddies {
		b.ImCapacityBytes, b.ImFragmentBytes, b.ImMaxFragments = 656, 166, 4
	}
	h := startUp(t, f)
	h.keys("enter") // Alice
	h.waitView("158 bytes left (1/4)")
	h.keys(strings.Repeat("a", 657))
	h.waitView("1 byte over (max 656)")
	h.keys("enter")
	h.waitView("shorten the message to send it")
	if sent, _, _ := f.calls(); len(sent) != 0 {
		t.Fatalf("over-long IM sent: %d", len(sent))
	}
}

func TestRouteBadge(t *testing.T) {
	t.Parallel()
	f := fourBuddies()
	f.buddies[0].Route = pb.Route_ROUTE_IP_DIRECT // Alice, online
	f.buddies[1].Route = pb.Route_ROUTE_IP_RELAY  // Bob, away
	h := startUp(t, f)
	h.waitView("Alice")
	list := h.listText()
	var alice, bob, dave string
	for _, l := range strings.Split(list, "\n") {
		switch {
		case strings.Contains(l, "Alice"):
			alice = l
		case strings.Contains(l, "Bob"):
			bob = l
		case strings.Contains(l, "Dave"):
			dave = l
		}
	}
	if !strings.Contains(alice, "🌐") || strings.Contains(alice, "relay") || !strings.Contains(bob, "🌐 relay") ||
		strings.Contains(dave, "🌐") {
		t.Fatalf("buddy list:\n%s", list)
	}
}
