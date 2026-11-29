package daemon

import (
	"errors"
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
	if _, err := n.SendIM(ctx, "Bob", strings.Repeat("a", 657)); err != nil {
		t.Fatalf("657 bytes at a small seq: %v", err)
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
	_, err := n.SendIM(ctx, "Bob", strings.Repeat("a", 657))
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "carries 656") {
		t.Fatalf("657 bytes at seq 128: %v", err)
	}
	if _, err := n.SendIM(ctx, "Bob", strings.Repeat("a", 656)); err != nil {
		t.Fatalf("656 bytes at seq 128: %v", err)
	}
	if got := n.BuddyRoute(b); got != RouteNone {
		t.Fatalf("offline route %v", got)
	}
}
