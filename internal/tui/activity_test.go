package tui

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// clock is a settable test clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
	return c.t
}

func TestActivityReports(t *testing.T) {
	t.Parallel()
	f := fourBuddies()
	clk := &clock{t: testNow}
	opt := testOptions(f.connect)
	opt.Now = clk.now
	opt.ActivityEvery = 150 * time.Millisecond
	h := start(t, opt)
	waitCalls := func(n int) []time.Time {
		t.Helper()
		h.waitFor("activity reports", func() bool { return len(f.activityCalls()) >= n })
		return f.activityCalls()
	}

	// Connecting reports the TUI's start.
	if got := waitCalls(1); !got[0].Equal(testNow) {
		t.Fatalf("first report %v, want the start %v", got[0], testNow)
	}

	// Keys within the window fold into one trailing report with the
	// latest key's time.
	clk.add(10 * time.Millisecond)
	h.keys("j")
	last := clk.add(10 * time.Millisecond)
	h.keys("k")
	if n := len(f.activityCalls()); n != 1 {
		t.Fatalf("%d reports within the window, want 1", n)
	}
	if got := waitCalls(2); !got[1].Equal(last) {
		t.Fatalf("trailing report %v, want the last key %v", got[1], last)
	}

	// The first key after a quiet spell (being idle) is reported at once.
	idle := clk.add(10 * time.Minute)
	h.keys("j")
	if got := waitCalls(3); !got[2].Equal(idle) {
		t.Fatalf("report after idle %v, want %v", got[2], idle)
	}
	// A paste counts too, and is throttled like a key.
	h.update(tea.PasteMsg{Content: "x"})
	if n := len(f.activityCalls()); n != 3 {
		t.Fatalf("%d reports, want the paste throttled", n)
	}
	if got := waitCalls(4); !got[3].Equal(idle) {
		t.Fatalf("trailing report for the paste %v, want %v", got[3], idle)
	}

	// A reconnect reports the latest activity again.
	f.kill(status.Error(codes.Unavailable, "daemon shutting down"))
	h.waitFor("disconnect", func() bool { return h.m.conn != connUp })
	h.waitFor("reconnect", func() bool { return h.m.conn == connUp })
	if got := waitCalls(5); !got[4].Equal(idle) {
		t.Fatalf("report on reconnect %v, want %v", got[4], idle)
	}
}

func TestAwayMessageVariables(t *testing.T) {
	t.Parallel()
	f := fourBuddies()
	f.buddies[1].Presence.AwayMessage = "brb %n, since %t %%"
	f.status.KeyId = "~me\x1b]0;pwned\x07"
	h := startUp(t, f)
	h.selectBuddy("kbob0000")
	h.keys("enter")
	h.waitView("Bob · ~kbob · away: brb ~me�]0;pwned�, since 13:02 %")
	if strings.ContainsAny(h.m.awayText("%n"), "\x1b\x07") {
		t.Fatal("the expanded name was not cleaned")
	}
}

// %n is the display name we offer buddies when we have one.
func TestAwayMessageDisplayName(t *testing.T) {
	t.Parallel()
	f := fourBuddies()
	f.buddies[1].Presence.AwayMessage = "brb %n"
	f.status.DisplayName = "Alice\x1b[2J"
	h := startUp(t, f)
	h.selectBuddy("kbob0000")
	h.keys("enter")
	h.waitView("Bob · ~kbob · away: brb Alice�[2J")
}

func TestActivityNotSentWhileDown(t *testing.T) {
	t.Parallel()
	f := newFake()
	f.dialErrs = []error{&NotRunningError{Reason: "no socket"}}
	clk := &clock{t: testNow}
	opt := testOptions(f.connect)
	opt.Now = clk.now
	opt.BackoffMin, opt.BackoffMax = 50*time.Millisecond, 50*time.Millisecond
	h := start(t, opt)
	h.waitFor("down", func() bool { return h.m.conn == connDown })
	at := clk.add(time.Minute)
	h.keys("x") // not a key the down screen uses
	if n := len(f.activityCalls()); n != 0 {
		t.Fatalf("%d reports while down", n)
	}
	h.waitFor("connected", func() bool { return h.m.conn == connUp })
	h.waitFor("report", func() bool { return len(f.activityCalls()) == 1 })
	if got := f.activityCalls(); !slices.Equal(got, []time.Time{at}) {
		t.Fatalf("reports %v, want the key while down (%v)", got, at)
	}
}
