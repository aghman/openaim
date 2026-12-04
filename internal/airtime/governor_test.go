package airtime

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/aghman/openaim/internal/metrics"
)

// fakeClock is a manual Clock, like the router's. AfterFunc calls with
// d ≤ 0 run at once in a goroutine; others run (synchronously) from Advance.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	c    *fakeClock
	at   time.Time
	f    func()
	done bool
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1_800_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, f func()) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, at: c.now.Add(d), f: f}
	if d <= 0 {
		t.done = true
		go f()
		return t
	}
	c.timers = append(c.timers, t)
	return t
}

func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := !t.done
	t.done = true
	return was
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due, keep []*fakeTimer
	for _, t := range c.timers {
		switch {
		case t.done:
		case !t.at.After(c.now):
			t.done = true
			due = append(due, t)
		default:
			keep = append(keep, t)
		}
	}
	c.timers = keep
	c.mu.Unlock()
	sort.SliceStable(due, func(i, j int) bool { return due[i].at.Before(due[j].at) })
	for _, t := range due {
		t.f()
	}
}

type harness struct {
	t      *testing.T
	clk    *fakeClock
	g      *Governor
	cancel context.CancelFunc

	mu   sync.Mutex
	sent []string
}

// newHarness makes a governor on a fake clock. Run isn't started until
// start, so tests can queue items first.
func newHarness(t *testing.T, cfg Config) *harness {
	t.Helper()
	h := &harness{t: t, clk: newFakeClock()}
	cfg.Clock = h.clk
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.g = g
	return h
}

func (h *harness) start() {
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	go h.g.Run(ctx)
	h.t.Cleanup(func() {
		cancel()
		<-h.g.done
	})
}

// sync waits until Run has released everything it can and is idle.
func (h *harness) sync() {
	ch := make(chan struct{})
	select {
	case h.g.syncCh <- ch:
		<-ch
	case <-h.g.done:
	}
}

func (h *harness) advance(d time.Duration) {
	h.clk.Advance(d)
	h.sync()
}

func (h *harness) item(c Class, name string) Item {
	return Item{Class: c, Size: 200, Send: func(context.Context) error {
		h.mu.Lock()
		h.sent = append(h.sent, name)
		h.mu.Unlock()
		return nil
	}}
}

func (h *harness) enqueue(c Class, name string) *Ticket {
	t := h.g.Enqueue(h.item(c, name))
	if h.cancel != nil {
		h.sync()
	}
	return t
}

// take returns what was sent since the last take.
func (h *harness) take() []string {
	h.sync()
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.sent
	h.sent = nil
	return s
}

func (h *harness) expectSent(want ...string) {
	h.t.Helper()
	if got := h.take(); !slices.Equal(got, want) {
		h.t.Fatalf("sent %q, want %q", got, want)
	}
}

func names(prefix string, n int) []string {
	var s []string
	for i := range n {
		s = append(s, fmt.Sprintf("%s%d", prefix, i))
	}
	return s
}

func wantErr(t *testing.T, tk *Ticket, want error) {
	t.Helper()
	select {
	case <-tk.Done():
	case <-time.After(5 * time.Second):
		t.Fatalf("ticket not done, want %v", want)
	}
	if !errors.Is(tk.Err(), want) {
		t.Fatalf("ticket err %v, want %v", tk.Err(), want)
	}
}

func notDone(t *testing.T, tk *Ticket) {
	t.Helper()
	select {
	case <-tk.Done():
		t.Fatalf("ticket done early: %v", tk.Err())
	default:
	}
}

// At 1% a budget is 36 s, which holds 18 LongFast 200 B frames (1.91 s
// each) for IMs and acks, and 15 under the 80% (28.8 s) lower classes may
// use.
const (
	onePctIM  = 18
	onePctLow = 15
)

func TestPriorityOrderAndFIFO(t *testing.T) {
	h := newHarness(t, Config{})
	for _, it := range []struct {
		c    Class
		name string
	}{
		{Nearby, "nearby1"}, {Presence, "presence1"}, {IM, "im1"}, {Profile, "profile1"},
		{Ack, "ack1"}, {IM, "im2"}, {Presence, "presence2"}, {Ack, "ack2"}, {Nearby, "nearby2"},
	} {
		h.enqueue(it.c, it.name)
	}
	h.start()
	h.expectSent("im1", "im2", "ack1", "ack2", "presence1", "presence2", "profile1", "nearby1", "nearby2")
	s := h.g.Status()
	if s.Counts[IM].Sent != 2 || s.Counts[Nearby].Sent != 2 || s.Counts[Profile].Sent != 1 {
		t.Fatalf("counts %+v", s.Counts)
	}
	for c, n := range s.Queued {
		if n != 0 {
			t.Fatalf("%v: %d still queued", Class(c), n)
		}
	}
}

func TestBudgetExhaustionAndRefill(t *testing.T) {
	h := newHarness(t, Config{DutyCycle: 1})
	h.start()
	frame := h.g.Airtime(200)
	var tks []*Ticket
	for _, n := range names("a", onePctIM) {
		tks = append(tks, h.enqueue(IM, n))
	}
	h.expectSent(names("a", onePctIM)...)
	h.advance(10 * time.Minute)
	late := h.enqueue(IM, "late")
	h.expectSent()
	notDone(t, late)
	s := h.g.Status()
	if s.Used != onePctIM*frame || s.Remaining != s.Budget-s.Used || s.FromRadio || s.Queued[IM] != 1 {
		t.Fatalf("status %+v", s)
	}
	wantErr(t, tks[0], nil)

	// Just before the first frames leave the window: still nothing.
	h.advance(50*time.Minute - time.Nanosecond)
	h.expectSent()
	// The 18 frames sent at t0 leave the window at t0+1h exactly.
	h.advance(time.Nanosecond)
	h.expectSent("late")
	wantErr(t, late, nil)
	if s := h.g.Status(); s.Used != frame || s.LocalUsed != frame {
		t.Fatalf("after refill: used %v local %v", s.Used, s.LocalUsed)
	}
}

func TestReserveForIMAndAck(t *testing.T) {
	h := newHarness(t, Config{DutyCycle: 1})
	h.start()
	for _, n := range names("p", onePctLow+3) {
		h.enqueue(Presence, n)
	}
	h.expectSent(names("p", onePctLow)...)
	if q := h.g.Status().Queued[Presence]; q != 3 {
		t.Fatalf("presence queued %d", q)
	}
	// IMs and acks still have the reserve: 18 − 15 = 3 frames.
	h.enqueue(Ack, "ack0")
	h.enqueue(IM, "im0")
	h.enqueue(IM, "im1")
	h.expectSent("ack0", "im0", "im1")
	h.enqueue(IM, "im2")
	h.expectSent()
	s := h.g.Status()
	if s.Queued[IM] != 1 || s.Queued[Presence] != 3 || s.Remaining >= h.g.Airtime(200) {
		t.Fatalf("status %+v", s)
	}
}

func TestBusyChannelGating(t *testing.T) {
	h := newHarness(t, Config{})
	h.start()
	h.g.Observe(Telemetry{HasChannelUtil: true, ChannelUtil: 25})
	h.enqueue(Presence, "presence")
	h.enqueue(Nearby, "nearby")
	h.enqueue(Profile, "profile")
	h.enqueue(Ack, "ack")
	h.enqueue(IM, "im")
	h.expectSent("ack", "im")
	if s := h.g.Status(); !s.Busy || s.Queued[Presence] != 1 || s.ChannelUtil != 25 {
		t.Fatalf("status %+v", s)
	}
	// Still busy a minute later; time alone doesn't clear it.
	h.advance(time.Minute)
	h.expectSent()
	// A reading below the threshold releases the rest, in order.
	h.g.Observe(Telemetry{HasChannelUtil: true, ChannelUtil: 24.9})
	h.expectSent("presence", "profile", "nearby")
	if h.g.Status().Busy {
		t.Fatal("still busy")
	}
}

func TestBusyThresholdConfigurable(t *testing.T) {
	h := newHarness(t, Config{BusyThreshold: 50})
	h.start()
	h.g.Observe(Telemetry{HasChannelUtil: true, ChannelUtil: 40})
	h.enqueue(Presence, "presence")
	h.expectSent("presence")
}

func TestPresenceSupersededInPlace(t *testing.T) {
	h := newHarness(t, Config{})
	h.start()
	h.g.Observe(Telemetry{HasChannelUtil: true, ChannelUtil: 60})
	beacon := func(name string) *Ticket {
		it := h.item(Presence, name)
		it.Key = "beacon"
		return h.g.Enqueue(it)
	}
	old := beacon("beacon-old")
	other := h.g.Enqueue(Item{Class: Presence, Size: 50, Key: "other", Send: h.item(Presence, "other").Send})
	newer := beacon("beacon-new")
	wantErr(t, old, ErrSuperseded)
	if s := h.g.Status(); s.Queued[Presence] != 2 || s.Counts[Presence].Superseded != 1 {
		t.Fatalf("status %+v", s)
	}
	h.g.Observe(Telemetry{HasChannelUtil: true, ChannelUtil: 1})
	// The newer beacon took the old one's place, ahead of "other".
	h.expectSent("beacon-new", "other")
	wantErr(t, newer, nil)
	wantErr(t, other, nil)
	// A key only supersedes within its class.
	h.g.Observe(Telemetry{HasChannelUtil: true, ChannelUtil: 60})
	a := h.g.Enqueue(Item{Class: Profile, Size: 10, Key: "beacon", Send: h.item(Profile, "x").Send})
	beacon("b2")
	notDone(t, a)
}

func TestStalePresenceDropped(t *testing.T) {
	h := newHarness(t, Config{})
	h.start()
	h.g.Observe(Telemetry{HasChannelUtil: true, ChannelUtil: 30})
	it := h.item(Presence, "presence")
	it.StaleAfter = 5 * time.Minute
	tk := h.g.Enqueue(it)
	keep := h.enqueue(Profile, "profile") // no StaleAfter: waits
	h.advance(5*time.Minute - time.Nanosecond)
	notDone(t, tk)
	// The governor wakes itself at the expiry; no other input is needed.
	h.advance(time.Nanosecond)
	wantErr(t, tk, ErrStale)
	if s := h.g.Status(); s.Counts[Presence].Stale != 1 || s.Queued[Presence] != 0 || s.Queued[Profile] != 1 {
		t.Fatalf("status %+v", s)
	}
	h.g.Observe(Telemetry{HasChannelUtil: true, ChannelUtil: 0})
	h.expectSent("profile")
	wantErr(t, keep, nil)
}

// Stale presence is dropped even while waiting for budget, and doesn't
// count against it.
func TestStaleWhileWaitingForBudget(t *testing.T) {
	h := newHarness(t, Config{DutyCycle: 1})
	h.start()
	for _, n := range names("p", onePctLow) {
		h.enqueue(Presence, n)
	}
	h.take()
	it := h.item(Presence, "stale")
	it.StaleAfter = time.Minute
	tk := h.g.Enqueue(it)
	h.advance(time.Minute)
	wantErr(t, tk, ErrStale)
	h.expectSent()
}

func TestQueueBackpressure(t *testing.T) {
	h := newHarness(t, Config{})
	h.start()
	h.g.Observe(Telemetry{HasQueue: true, QueueFree: 2, QueueMax: 16})
	for _, n := range names("m", 6) {
		h.enqueue(IM, n)
	}
	h.expectSent("m0", "m1")
	if s := h.g.Status(); s.QueueFree != 0 || s.QueueMax != 16 || !s.HasQueue {
		t.Fatalf("status %+v", s)
	}
	h.g.Observe(Telemetry{HasQueue: true, QueueFree: 1, QueueMax: 16})
	h.expectSent("m2")
	// No QueueStatus for DefaultQueueProbeAfter: one frame goes to probe.
	h.advance(DefaultQueueProbeAfter - time.Nanosecond)
	h.expectSent()
	h.advance(time.Nanosecond)
	h.expectSent("m3")
	h.advance(DefaultQueueProbeAfter)
	h.expectSent("m4")
	h.g.Observe(Telemetry{HasQueue: true, QueueFree: 10, QueueMax: 16})
	h.expectSent("m5")
	if s := h.g.Status(); s.QueueFree != 9 {
		t.Fatalf("queue free %d", s.QueueFree)
	}
}

func TestTelemetryOverridesLocalAccounting(t *testing.T) {
	h := newHarness(t, Config{DutyCycle: 1})
	h.start()
	frame := h.g.Airtime(200)

	// The radio has been busy relaying: it reports the whole 1% used, so
	// nothing goes although we have sent nothing ourselves.
	h.g.Observe(Telemetry{HasAirUtilTx: true, AirUtilTx: 1})
	h.enqueue(IM, "blocked")
	h.expectSent()
	s := h.g.Status()
	if !s.FromRadio || s.Used != 36*time.Second || s.LocalUsed != 0 || s.AirUtilTx != 1 {
		t.Fatalf("status %+v", s)
	}
	// A new reading of 0.5% (18 s) leaves room for 9 frames of 1.91 s,
	// counted locally on top of the reading until the next one.
	h.g.Observe(Telemetry{HasAirUtilTx: true, AirUtilTx: 0.5})
	for _, n := range names("b", 9) {
		h.enqueue(IM, n)
	}
	h.expectSent(append([]string{"blocked"}, names("b", 8)...)...)
	if s := h.g.Status(); s.Used != 18*time.Second+9*frame {
		t.Fatalf("used %v", s.Used)
	}
	// The radio says it has sent next to nothing (say, the daemon
	// restarted and our ledger is wrong, or frames were refused):
	// everything we counted locally is replaced by its reading.
	h.g.Observe(Telemetry{HasAirUtilTx: true, AirUtilTx: 0})
	h.expectSent("b8")
	s = h.g.Status()
	if s.Used != frame || s.LocalUsed != 10*frame {
		t.Fatalf("used %v local %v", s.Used, s.LocalUsed)
	}
}

// A reading is held for a whole window (the worst case), then expires.
func TestTelemetryExpires(t *testing.T) {
	h := newHarness(t, Config{DutyCycle: 1})
	h.start()
	h.g.Observe(Telemetry{HasAirUtilTx: true, AirUtilTx: 5})
	h.enqueue(IM, "im")
	h.advance(time.Hour - time.Nanosecond)
	h.expectSent()
	h.advance(time.Nanosecond)
	h.expectSent("im")
	if s := h.g.Status(); s.FromRadio || s.Used != h.g.Airtime(200) {
		t.Fatalf("status %+v", s)
	}
}

func TestFailedSendRefunded(t *testing.T) {
	h := newHarness(t, Config{DutyCycle: 1})
	h.start()
	boom := errors.New("radio said no")
	tk := h.g.Enqueue(Item{Class: IM, Size: 200, Send: func(context.Context) error { return boom }})
	wantErr(t, tk, boom)
	h.sync()
	s := h.g.Status()
	if s.Counts[IM].Failed != 1 || s.Used != 0 {
		t.Fatalf("status %+v", s)
	}
}

func TestBadItems(t *testing.T) {
	h := newHarness(t, Config{})
	send := func(context.Context) error { return nil }
	wantErr(t, h.g.Enqueue(Item{Class: IM, Size: 10}), ErrBadItem)
	wantErr(t, h.g.Enqueue(Item{Class: NumClasses, Size: 10, Send: send}), ErrBadItem)
	wantErr(t, h.g.Enqueue(Item{Class: IM, Size: MaxLoRaPayload - DefaultOverhead + 1, Send: send}), ErrTooLarge)
	// A frame bigger than the budget itself can never go.
	tiny := newHarness(t, Config{DutyCycle: 0.01}) // 360 ms
	wantErr(t, tiny.g.Enqueue(Item{Class: IM, Size: 10, Send: send}), ErrTooLarge)
}

func TestSubmitAndCancel(t *testing.T) {
	h := newHarness(t, Config{})
	h.start()
	if err := h.g.Submit(context.Background(), h.item(IM, "im")); err != nil {
		t.Fatal(err)
	}
	h.expectSent("im")

	h.g.Observe(Telemetry{HasChannelUtil: true, ChannelUtil: 90})
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- h.g.Submit(ctx, h.item(Nearby, "nearby")) }()
	for h.g.Status().Queued[Nearby] == 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Fatalf("Submit: %v", err)
	}
	s := h.g.Status()
	if s.Queued[Nearby] != 0 || s.Counts[Nearby].Canceled != 1 {
		t.Fatalf("status %+v", s)
	}
	h.g.Observe(Telemetry{HasChannelUtil: true, ChannelUtil: 0})
	h.expectSent()
}

func TestShutdownWithItemsQueued(t *testing.T) {
	h := newHarness(t, Config{})
	inSend := make(chan struct{})
	inflight := h.g.Enqueue(Item{Class: IM, Size: 200, Send: func(ctx context.Context) error {
		close(inSend)
		<-ctx.Done()
		return ctx.Err()
	}})
	h.start()
	<-inSend
	queued := h.g.Enqueue(h.item(Ack, "ack"))
	errc := make(chan error, 3)
	for range 3 {
		go func() { errc <- h.g.Submit(context.Background(), h.item(Presence, "p")) }()
	}
	for h.g.Status().Queued[Presence] < 3 {
		time.Sleep(time.Millisecond)
	}
	h.cancel()
	select {
	case <-h.g.done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	wantErr(t, inflight, context.Canceled)
	wantErr(t, queued, ErrClosed)
	for range 3 {
		select {
		case err := <-errc:
			if !errors.Is(err, ErrClosed) {
				t.Fatalf("Submit: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Submit hung")
		}
	}
	wantErr(t, h.g.Enqueue(h.item(IM, "after")), ErrClosed)
	if err := h.g.Submit(context.Background(), h.item(IM, "after")); !errors.Is(err, ErrClosed) {
		t.Fatalf("Submit after stop: %v", err)
	}
	if got := h.take(); len(got) != 0 {
		t.Fatalf("sent %q after shutdown", got)
	}
}

func TestMetrics(t *testing.T) {
	h := newHarness(t, Config{Region: "EU_868"})
	r := metrics.New()
	h.g.RegisterMetrics(r)
	h.start()
	h.g.Observe(Telemetry{HasChannelUtil: true, ChannelUtil: 30, HasAirUtilTx: true, AirUtilTx: 2, HasQueue: true, QueueFree: 7, QueueMax: 16})
	h.enqueue(IM, "im")
	h.enqueue(Presence, "p")
	h.take()
	snap := r.Snapshot()
	for name, want := range map[string]float64{
		"openaim_airtime_im_sent_total":             1,
		"openaim_airtime_presence_queued":           1,
		"openaim_airtime_budget_seconds":            360,
		"openaim_airtime_busy":                      1,
		"openaim_radio_channel_utilization_percent": 30,
		"openaim_radio_air_util_tx_percent":         2,
		"openaim_radio_queue_free":                  6,
	} {
		if got := snap.Value(name); got != want {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	if got := snap.Value("openaim_airtime_used_seconds"); math.Abs(got-72-h.g.Airtime(200).Seconds()) > 1e-9 {
		t.Errorf("used %v", got)
	}
}
