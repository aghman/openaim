package daemon

import (
	"errors"
	"testing"

	"github.com/aghman/openaim/internal/keystore"
	"github.com/aghman/openaim/internal/store"
)

func TestSetBuddyHandle(t *testing.T) {
	h := newHandleNode(t)
	bob, carol := peer(t, 2), peer(t, 3)
	if _, err := h.AddBuddy(ctx, bob.Public().String(), "Bob", ""); err != nil {
		t.Fatal(err)
	}
	h.dns.publish("bob.example.com", bob, "/dns/inbox.example.com/tcp/4001")
	h.dns.publish("carol.example.com", carol, "")
	sub := h.Subscribe()
	defer sub.Close()

	// A bare name, verified against the pinned key, is kept with its check.
	b, c, err := h.SetBuddyHandle(ctx, "Bob", "@Bob")
	if err != nil {
		t.Fatal(err)
	}
	if b.Handle != "bob.example.com" || b.Key != bob.Public() || c == nil || c.Status != store.HandleVerified ||
		c.InboxHint != "/dns/inbox.example.com/tcp/4001" || c.BuddyID != b.ID {
		t.Fatalf("set: %+v %+v", b, c)
	}
	if got := h.check(t, b.ID); got.Status != store.HandleVerified {
		t.Fatalf("stored check %+v", got)
	}
	if e := nextEvent(t, sub); e.Kind != EventBuddyChanged || e.Buddy.Handle != "bob.example.com" || e.HandleCheck == nil {
		t.Fatalf("event %+v", e)
	}
	if got, err := h.FindBuddy(ctx, "bob.example.com"); err != nil || got.ID != b.ID {
		t.Fatalf("find by the new handle: %v %v", got.ID, err)
	}

	// Never re-pins: a handle proving another key, or nothing, or a failed
	// lookup leaves the buddy as it was.
	for _, tc := range []struct {
		handle string
		want   error
	}{
		{"carol.example.com", ErrHandleUnverified},
		{"nobody.example.com", ErrHandleUnverified},
		{"not a handle", ErrInvalid},
	} {
		if _, _, err := h.SetBuddyHandle(ctx, "Bob", tc.handle); !errors.Is(err, tc.want) {
			t.Fatalf("%s: %v, want %v", tc.handle, err, tc.want)
		}
	}
	h.dns.setFailB(true)
	if _, _, err := h.SetBuddyHandle(ctx, "Bob", "carol.example.com"); !errors.Is(err, ErrHandleUnreachable) {
		t.Fatalf("unreachable: %v", err)
	}
	h.dns.setFailB(false)
	if got, _ := h.FindBuddy(ctx, "Bob"); got.Key != bob.Public() || got.Handle != "bob.example.com" {
		t.Fatalf("after refusals: %+v", got)
	}
	noEvent(t, sub)

	// Clearing removes the handle and its check state.
	b, c, err = h.SetBuddyHandle(ctx, "Bob", " ")
	if err != nil || b.Handle != "" || c != nil {
		t.Fatalf("clear: %+v %+v %v", b, c, err)
	}
	if _, err := h.store.HandleCheck(ctx, b.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("check state after clear: %v", err)
	}
	if _, _, err := h.SetBuddyHandle(ctx, "nobody", "bob.example.com"); !errors.Is(err, ErrUnknownBuddy) {
		t.Fatalf("unknown buddy: %v", err)
	}
}

// A backup holds no handle check state, so restoring one makes every
// restored handle due for a re-check at once.
func TestRestoreSchedulesHandleRechecks(t *testing.T) {
	h := newHandleNode(t)
	bob := peer(t, 2)
	h.dns.publish("bob.example.com", bob, "")
	if _, err := h.AddBuddyWith(ctx, AddBuddyOptions{Handle: "bob.example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AddBuddy(ctx, peer(t, 3).Public().String(), "Carol", ""); err != nil {
		t.Fatal(err)
	}
	if due, _ := h.store.DueHandleChecks(ctx, h.clock.Now(), 10); len(due) != 0 {
		t.Fatalf("due before restore: %d", len(due))
	}
	pass := []byte("backup pass")
	e, err := h.ExportBackup(ctx, pass)
	if err != nil {
		t.Fatal(err)
	}
	bk, err := keystore.DecodeBackup(e, pass)
	if err != nil {
		t.Fatal(err)
	}
	dir := tempDir(t)
	c := initCfg(dir)
	c.FromBackup = bk
	res, err := InitIdentity(ctx, c)
	if err != nil || res.Buddies != 2 || res.HandleRechecks != 1 {
		t.Fatalf("restore %+v %v", res, err)
	}
	r := &handleNode{dir: dir, dns: h.dns, clock: h.clock}
	n := r.reopen(t)
	due, err := n.store.DueHandleChecks(ctx, h.clock.Now(), 10)
	if err != nil || len(due) != 1 || due[0].Handle != "bob.example.com" {
		t.Fatalf("due after restore: %+v %v", due, err)
	}
	if got, err := n.RecheckDueHandles(ctx); err != nil || got != 1 {
		t.Fatalf("recheck after restore: %d %v", got, err)
	}
}
