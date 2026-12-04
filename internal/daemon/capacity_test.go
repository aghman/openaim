package daemon

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestIMCapacity(t *testing.T) {
	for seq, want := range map[uint64]int{1: 657, 127: 657, 128: 656, 16383: 656, 16384: 655} {
		if got := IMCapacity(seq); got != want {
			t.Errorf("IMCapacity(%d) = %d, want %d", seq, got, want)
		}
	}
}

// The budget follows the buddy's seq: past 127 the varint takes a byte
// more, and SendIM agrees with what IMCapacity said.
func TestIMCapacityFollowsSeq(t *testing.T) {
	dir := tempDir(t)
	if _, err := Init(ctx, initCfg(dir)); err != nil {
		t.Fatal(err)
	}
	n := open(t, dir)
	bob := peer(t, 2)
	if _, err := n.AddBuddy(ctx, bob.Public().String(), "Bob", ""); err != nil {
		t.Fatal(err)
	}
	b, _ := n.FindBuddy(ctx, "Bob")
	if got := IMCapacity(b.SendSeq + 1); got != 657 {
		t.Fatalf("capacity at seq %d: %d", b.SendSeq+1, got)
	}
	if m, err := n.SendIM(ctx, "Bob", strings.Repeat("a", 657)); err != nil || m.IPOnly || m.FragCount != 4 {
		t.Fatalf("657 bytes at a small seq: %+v, %v", m, err)
	}
	for b.SendSeq < 127 {
		if _, err := n.SendIM(ctx, "Bob", "x"); err != nil {
			t.Fatal(err)
		}
		b, _ = n.FindBuddy(ctx, "Bob")
	}
	if got := IMCapacity(b.SendSeq + 1); b.SendSeq != 127 || got != 656 {
		t.Fatalf("capacity at seq %d: %d", b.SendSeq+1, got)
	}
	// One byte too many for the mesh: sealed in the IP layout, IP-only.
	m, err := n.SendIM(ctx, "Bob", strings.Repeat("a", 657))
	if err != nil || !m.IPOnly || m.FragCount != 1 {
		t.Fatalf("657 bytes at seq 128: %+v, %v", m, err)
	}
	if m, err := n.SendIM(ctx, "Bob", strings.Repeat("a", 656)); err != nil || m.IPOnly {
		t.Fatalf("656 bytes at seq 130: %+v, %v", m, err)
	}
	h, err := n.History(ctx, "Bob", 2)
	if err != nil || len(h) != 2 || !h[0].IPOnly || h[1].IPOnly || len(h[0].Text) != 657 {
		t.Fatalf("history %+v %v", h, err)
	}
	// The IP layout has its limit too.
	b, _ = n.FindBuddy(ctx, "Bob")
	max := imCapacityIn(LongLayout, b.SendSeq+1)
	if _, err := n.SendIM(ctx, "Bob", strings.Repeat("a", max+1)); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), fmt.Sprintf("at most %d", max)) {
		t.Fatalf("%d bytes: %v", max+1, err)
	}
	if m, err := n.SendIM(ctx, "Bob", strings.Repeat("a", max)); err != nil || !m.IPOnly || m.FragCount != 16 {
		t.Fatalf("%d bytes: %+v %v", max, m, err)
	}
	if got := n.BuddyRoute(b); got != RouteNone {
		t.Fatalf("offline route %v", got)
	}
}
