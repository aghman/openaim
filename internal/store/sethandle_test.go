package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSetBuddyHandleAndSchedule(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "openaim.db"))
	id, err := s.AddBuddy(ctx, Buddy{Key: key(t, 1), State: Accepted})
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(1_000_000)
	c := HandleCheck{Status: HandleVerified, LastResult: HandleVerified, CheckedAt: now, VerifiedAt: now,
		NextCheck: now.Add(30 * 24 * time.Hour), InboxHint: "/dns/x/tcp/1"}
	if err := s.SetBuddyHandle(ctx, id, "bob.example.com", &c); err != nil {
		t.Fatal(err)
	}
	b, err := s.Buddy(ctx, id)
	if err != nil || b.Handle != "bob.example.com" || b.Key != key(t, 1) {
		t.Fatalf("buddy %+v %v", b, err)
	}
	got, err := s.HandleCheck(ctx, id)
	if err != nil || got.Status != HandleVerified || got.InboxHint != "/dns/x/tcp/1" {
		t.Fatalf("check %+v %v", got, err)
	}

	// Scheduling only ever moves the next check earlier.
	if err := s.ScheduleHandleCheck(ctx, id, now); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.HandleCheck(ctx, id); !got.NextCheck.Equal(now) {
		t.Fatalf("scheduled %v", got.NextCheck)
	}
	if err := s.ScheduleHandleCheck(ctx, id, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.HandleCheck(ctx, id); !got.NextCheck.Equal(now) {
		t.Fatalf("scheduled later: %v", got.NextCheck)
	}
	if due, err := s.DueHandleChecks(ctx, now, 10); err != nil || len(due) != 1 {
		t.Fatalf("due %v %v", due, err)
	}

	// Removing the handle removes its state.
	if err := s.SetBuddyHandle(ctx, id, "", nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := s.Buddy(ctx, id); b.Handle != "" {
		t.Fatalf("handle after clear %q", b.Handle)
	}
	if _, err := s.HandleCheck(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("check after clear: %v", err)
	}
	if err := s.ScheduleHandleCheck(ctx, id, now); err != nil {
		t.Fatal(err) // nothing to schedule
	}

	if err := s.SetBuddyHandle(ctx, id, "x.example.com", nil); err == nil {
		t.Fatal("handle without a check accepted")
	}
	if err := s.SetBuddyHandle(ctx, id, "", &c); err == nil {
		t.Fatal("check without a handle accepted")
	}
	if err := s.SetBuddyHandle(ctx, 999, "x.example.com", &c); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown buddy: %v", err)
	}
}
