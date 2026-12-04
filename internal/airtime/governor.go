// Package airtime is the mesh airtime governor (design §6.2): it decides
// when each frame bound for the Meshtastic radio may go, so that OpenAIM
// stays inside the region's duty cycle, backs off when the channel is
// busy, never overfills the radio's TX queue, and spends what airtime
// there is on IMs and acks first.
//
// Callers hand it Items (a class, a size and a Send func); Run releases
// them in priority order, IM > Ack > Presence > Profile > Nearby, FIFO
// within a class. Observe feeds it the radio's telemetry: DeviceMetrics'
// channel_utilization and air_util_tx, and QueueStatus. See docs/airtime.md
// for the rules and where each default comes from.
//
// The package knows nothing about frames, routes or the mesh transport;
// the daemon wires it in.
package airtime

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Class is what a frame is for. Lower values go first.
type Class int

const (
	IM Class = iota
	Ack
	Presence
	Profile
	Nearby

	NumClasses = 5
)

var classNames = [NumClasses]string{"im", "ack", "presence", "profile", "nearby"}

func (c Class) String() string {
	if c < 0 || c >= NumClasses {
		return fmt.Sprintf("class(%d)", int(c))
	}
	return classNames[c]
}

// reserved reports whether the class may use the whole budget and is
// released while the channel is busy.
func (c Class) reserved() bool { return c == IM || c == Ack }

// Window is the span the duty cycle is measured over: the last hour, as
// the firmware's air_util_tx is.
const Window = time.Hour

// Defaults.
const (
	// DefaultBusyThreshold is the channel utilization, in percent, at and
	// above which only IMs and acks are released. It is design §6.2's 25%,
	// which is also the firmware's own "polite" channel utilization limit
	// (AirTime::polite_channel_util_percent).
	DefaultBusyThreshold = 25.0

	// DefaultLowClassShare is the share of the budget Presence, Profile and
	// Nearby may use. The rest is a reserve only IMs and acks may spend.
	DefaultLowClassShare = 0.8

	// DefaultQueueProbeAfter is how long the governor waits for a
	// QueueStatus after its estimate of the radio's free TX slots reaches
	// zero before it releases one frame anyway. The radio answers every
	// packet it is handed with a QueueStatus, so the probe refreshes the
	// estimate (or the radio refuses the packet and Send fails).
	DefaultQueueProbeAfter = 30 * time.Second
)

// Errors a Ticket can end with, besides the error Send returned.
var (
	ErrClosed     = errors.New("airtime: governor stopped")
	ErrStale      = errors.New("airtime: went stale while queued")
	ErrSuperseded = errors.New("airtime: superseded by a newer item")
	ErrCanceled   = errors.New("airtime: canceled")
	ErrTooLarge   = errors.New("airtime: too large for a LoRa packet or the airtime budget")
	ErrBadItem    = errors.New("airtime: bad item")
)

// Item is one frame waiting for airtime.
type Item struct {
	Class Class
	// Size is our frame's size in bytes. The governor adds the Meshtastic
	// overhead (Config.Overhead) before estimating time on air; a caller
	// sending on the PKC DM path adds PKCOverhead itself.
	Size int
	// Key, if set, makes the item supersede a queued item of the same class
	// with the same key: the newer one takes the older one's place in the
	// queue and the older one ends with ErrSuperseded. Presence beacons use
	// it so only the latest beacon waits.
	Key string
	// StaleAfter, if set, drops the item with ErrStale once it has waited
	// that long.
	StaleAfter time.Duration
	// Send hands the frame to the radio. It is called from Run's goroutine,
	// one at a time, with Run's context; it should return promptly.
	Send func(ctx context.Context) error
}

// Telemetry is what the radio reports. Each part is optional.
type Telemetry struct {
	// DeviceMetrics.channel_utilization: percent of the last minute the
	// radio heard the channel busy (anyone's traffic, including ours).
	HasChannelUtil bool
	ChannelUtil    float64
	// DeviceMetrics.air_util_tx: percent of the last hour this radio
	// transmitted (our frames, its own packets and its rebroadcasts).
	HasAirUtilTx bool
	AirUtilTx    float64
	// QueueStatus: free and total slots in the radio's TX queue.
	HasQueue  bool
	QueueFree int
	QueueMax  int
}

// Config configures a Governor. The zero value is usable: LongFast, a
// self-imposed 10% duty cycle, and the defaults above.
type Config struct {
	// Modem is the radio's modulation. If its SpreadingFactor is 0, Preset
	// is used, and if that is empty too, LongFast.
	Modem  Modem
	Preset Preset
	// Overhead is the bytes Meshtastic adds to every frame on air. 0 means
	// DefaultOverhead; negative means none.
	Overhead int
	// Region is the Meshtastic region (e.g. "EU_868"). It sets the duty
	// cycle when DutyCycle is 0 (RegionDutyCycle).
	Region string
	// DutyCycle is the budget in percent of Window.
	DutyCycle float64
	// LowClassShare is the share of the budget Presence, Profile and Nearby
	// may use (0 means DefaultLowClassShare).
	LowClassShare float64
	// BusyThreshold is the channel utilization, in percent, at which only
	// IMs and acks go (0 means DefaultBusyThreshold).
	BusyThreshold float64
	// QueueProbeAfter: see DefaultQueueProbeAfter (0 means it).
	QueueProbeAfter time.Duration
	Clock           Clock // nil means the real clock
}

// Counts are a class's counters since the governor was made.
type Counts struct {
	Sent       uint64 // Send returned nil
	Failed     uint64 // Send returned an error (its airtime is refunded)
	Stale      uint64 // dropped after StaleAfter
	Superseded uint64 // replaced by a newer item with the same Key
	Canceled   uint64 // canceled by the caller while queued
}

// Status is a snapshot of the governor, for the UI and metrics.
type Status struct {
	Queued [NumClasses]int
	Counts [NumClasses]Counts

	DutyCycle float64       // percent
	Budget    time.Duration // DutyCycle of Window
	Used      time.Duration // airtime counted against the budget now
	Remaining time.Duration // Budget − Used, at least 0
	LocalUsed time.Duration // our own releases in the last Window
	FromRadio bool          // Used is based on the radio's air_util_tx

	Busy           bool
	HasChannelUtil bool
	ChannelUtil    float64
	HasAirUtilTx   bool
	AirUtilTx      float64
	HasQueue       bool
	QueueFree      int // the governor's estimate since the last QueueStatus
	QueueMax       int
	LastTelemetry  time.Time // zero if none yet
}

// Governor releases Items within the airtime budget. Make one with New and
// run Run in a goroutine; Enqueue and Submit are safe for concurrent use.
type Governor struct {
	clock      Clock
	modem      Modem
	overhead   int
	dutyCycle  float64
	budget     time.Duration
	lowShare   float64
	busyThresh float64
	probeAfter time.Duration

	kick   chan struct{}
	syncCh chan chan struct{} // tests: wait until Run is idle
	done   chan struct{}      // closed when Run returns

	mu      sync.Mutex
	queues  [NumClasses][]*entry
	ledger  []release // our releases in the last Window, oldest first
	seq     uint64    // the last release's seq
	counts  [NumClasses]Counts
	running bool
	closed  bool

	hasUtil bool
	util    float64
	hasTx   bool
	txPct   float64
	txUsed  time.Duration
	txAt    time.Time
	txSeq   uint64 // releases up to this seq are in txUsed

	hasQueue    bool
	qFree, qMax int
	qAt         time.Time
	lastRelease time.Time
	lastTelem   time.Time
}

type entry struct {
	item    Item
	air     time.Duration
	expires time.Time // zero: never
	t       *Ticket
	seq     uint64 // set at release
}

type release struct {
	at  time.Time
	air time.Duration
	seq uint64
}

// New makes a Governor.
func New(cfg Config) (*Governor, error) {
	g := &Governor{
		clock:      cfg.Clock,
		modem:      cfg.Modem,
		overhead:   cfg.Overhead,
		dutyCycle:  cfg.DutyCycle,
		lowShare:   cfg.LowClassShare,
		busyThresh: cfg.BusyThreshold,
		probeAfter: cfg.QueueProbeAfter,
		kick:       make(chan struct{}, 1),
		syncCh:     make(chan chan struct{}),
		done:       make(chan struct{}),
	}
	if g.clock == nil {
		g.clock = realClock{}
	}
	if g.modem.SpreadingFactor == 0 {
		p := cfg.Preset
		if p == "" {
			p = LongFast
		}
		m, ok := p.Modem()
		if !ok {
			return nil, fmt.Errorf("airtime: unknown modem preset %q", p)
		}
		g.modem = m
	}
	if m := g.modem; m.SpreadingFactor < 6 || m.SpreadingFactor > 12 || m.BandwidthHz <= 0 ||
		m.CodingRate < 5 || m.CodingRate > 8 || m.Preamble < 0 {
		return nil, fmt.Errorf("airtime: bad modem %+v", m)
	}
	switch {
	case g.overhead == 0:
		g.overhead = DefaultOverhead
	case g.overhead < 0:
		g.overhead = 0
	}
	if g.dutyCycle == 0 {
		g.dutyCycle, _ = RegionDutyCycle(cfg.Region)
	}
	if g.dutyCycle <= 0 || g.dutyCycle > 100 {
		return nil, fmt.Errorf("airtime: duty cycle %v%% out of range", g.dutyCycle)
	}
	if g.lowShare == 0 {
		g.lowShare = DefaultLowClassShare
	}
	if g.lowShare <= 0 || g.lowShare > 1 {
		return nil, fmt.Errorf("airtime: low class share %v out of range", g.lowShare)
	}
	if g.busyThresh == 0 {
		g.busyThresh = DefaultBusyThreshold
	}
	if g.probeAfter <= 0 {
		g.probeAfter = DefaultQueueProbeAfter
	}
	g.budget = pctOfWindow(g.dutyCycle)
	return g, nil
}

func pctOfWindow(pct float64) time.Duration {
	return time.Duration(pct / 100 * float64(Window))
}

// Airtime is the estimated time on air of a frame of size bytes, overhead
// included.
func (g *Governor) Airtime(size int) time.Duration { return g.modem.TimeOnAir(size + g.overhead) }

// limit is the most airtime a class may have counted against the budget
// after its release.
func (g *Governor) limit(c Class) time.Duration {
	if c.reserved() {
		return g.budget
	}
	return time.Duration(float64(g.budget) * g.lowShare)
}

// Ticket follows one Item. Done is closed when it has been sent, has
// failed, or was dropped; Err then says which.
type Ticket struct {
	done chan struct{}
	err  error

	g *Governor
	e *entry // queued; nil once out of the queue (g.mu)
}

// Done is closed when the item has left the governor.
func (t *Ticket) Done() <-chan struct{} { return t.done }

// Err is nil if Send succeeded, Send's error, or one of this package's
// errors. Call it after Done is closed.
func (t *Ticket) Err() error { return t.err }

// Cancel takes the item out of the queue if it is still waiting, ending it
// with ErrCanceled, and reports whether it did. An item already being sent
// can't be canceled.
func (t *Ticket) Cancel() bool {
	if t.g == nil {
		return false
	}
	g := t.g
	g.mu.Lock()
	e := t.e
	if e == nil {
		g.mu.Unlock()
		return false
	}
	c := e.item.Class
	g.queues[c] = slices.DeleteFunc(g.queues[c], func(x *entry) bool { return x == e })
	t.e = nil
	g.counts[c].Canceled++
	g.mu.Unlock()
	t.finish(ErrCanceled)
	g.poke()
	return true
}

func (t *Ticket) finish(err error) {
	t.err = err
	close(t.done)
}

func doneTicket(err error) *Ticket {
	t := &Ticket{done: make(chan struct{})}
	t.finish(err)
	return t
}

// Enqueue queues an item and returns at once. Items that can never be sent
// (bad class, no Send, too large) and items enqueued after Run has
// stopped get a Ticket that is already done.
func (g *Governor) Enqueue(it Item) *Ticket {
	if it.Class < 0 || it.Class >= NumClasses || it.Send == nil || it.Size < 0 {
		return doneTicket(ErrBadItem)
	}
	if it.Size+g.overhead > MaxLoRaPayload {
		return doneTicket(ErrTooLarge)
	}
	air := g.Airtime(it.Size)
	if air > g.limit(it.Class) {
		return doneTicket(ErrTooLarge)
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return doneTicket(ErrClosed)
	}
	t := &Ticket{done: make(chan struct{}), g: g}
	e := &entry{item: it, air: air, t: t}
	t.e = e
	if it.StaleAfter > 0 {
		e.expires = g.clock.Now().Add(it.StaleAfter)
	}
	q := g.queues[it.Class]
	var old *entry
	if it.Key != "" {
		if i := slices.IndexFunc(q, func(x *entry) bool { return x.item.Key == it.Key }); i >= 0 {
			old, q[i] = q[i], e
			old.t.e = nil
			g.counts[it.Class].Superseded++
		}
	}
	if old == nil {
		g.queues[it.Class] = append(q, e)
	}
	g.mu.Unlock()
	if old != nil {
		old.t.finish(ErrSuperseded)
	}
	g.poke()
	return t
}

// Submit queues an item and waits until it has been sent or dropped. If
// ctx ends while it is still queued it is canceled and Submit returns
// ctx.Err(); once Send has started, Submit waits for it.
func (g *Governor) Submit(ctx context.Context, it Item) error {
	t := g.Enqueue(it)
	select {
	case <-t.Done():
		return t.Err()
	case <-ctx.Done():
		if t.Cancel() {
			return ctx.Err()
		}
		<-t.Done()
		return t.Err()
	}
}

// Observe feeds the governor the radio's telemetry.
func (g *Governor) Observe(tm Telemetry) {
	g.mu.Lock()
	now := g.clock.Now()
	g.lastTelem = now
	if tm.HasChannelUtil {
		g.hasUtil, g.util = true, tm.ChannelUtil
	}
	if tm.HasAirUtilTx {
		pct := min(max(tm.AirUtilTx, 0), 100)
		g.hasTx, g.txPct, g.txUsed, g.txAt, g.txSeq = true, pct, pctOfWindow(pct), now, g.seq
	}
	if tm.HasQueue {
		g.hasQueue, g.qFree, g.qMax, g.qAt = true, max(tm.QueueFree, 0), max(tm.QueueMax, 0), now
	}
	g.mu.Unlock()
	g.poke()
}

func (g *Governor) poke() {
	select {
	case g.kick <- struct{}{}:
	default:
	}
}

// used is the airtime counted against the budget at t: the radio's last
// air_util_tx reading, held until a whole Window has passed since it (the
// worst case: everything it counted might have been sent just before the
// reading), plus our releases in the Window since that reading. Without a
// reading it is our releases in the last Window. g.mu is held.
func (g *Governor) used(t time.Time) time.Duration {
	var u time.Duration
	if g.hasTx && t.Sub(g.txAt) < Window {
		u = g.txUsed
	}
	from := t.Add(-Window)
	for _, r := range g.ledger {
		if r.at.After(from) && !r.at.After(t) && (!g.hasTx || r.seq > g.txSeq) {
			u += r.air
		}
	}
	return u
}

func (g *Governor) localUsed(t time.Time) time.Duration {
	var u time.Duration
	from := t.Add(-Window)
	for _, r := range g.ledger {
		if r.at.After(from) {
			u += r.air
		}
	}
	return u
}

// fitsAt is the first time after now at which air more fits under limit,
// or zero if it never will on what is known now. g.mu is held.
func (g *Governor) fitsAt(now time.Time, air, limit time.Duration) time.Time {
	var ts []time.Time
	if g.hasTx && now.Sub(g.txAt) < Window {
		ts = append(ts, g.txAt.Add(Window))
	}
	for _, r := range g.ledger {
		if r.at.Add(Window).After(now) {
			ts = append(ts, r.at.Add(Window))
		}
	}
	slices.SortFunc(ts, func(a, b time.Time) int { return a.Compare(b) })
	for _, t := range ts {
		if g.used(t)+air <= limit {
			return t
		}
	}
	return time.Time{}
}

func (g *Governor) busy() bool { return g.hasUtil && g.util >= g.busyThresh }

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

// next drops stale items and takes the item to send now, if any. If there
// is none, wake is when to look again (zero: only when poked).
func (g *Governor) next(now time.Time) (send *entry, wake time.Time) {
	var dropped []*Ticket
	defer func() {
		for _, t := range dropped {
			t.finish(ErrStale)
		}
	}()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, time.Time{}
	}
	// Stale items go first, whatever their class.
	for c := range g.queues {
		g.queues[c] = slices.DeleteFunc(g.queues[c], func(e *entry) bool {
			if e.expires.IsZero() || now.Before(e.expires) {
				wake = earlier(wake, e.expires)
				return false
			}
			e.t.e = nil
			g.counts[c].Stale++
			dropped = append(dropped, e.t)
			return true
		})
	}
	from := now.Add(-Window)
	g.ledger = slices.DeleteFunc(g.ledger, func(r release) bool { return !r.at.After(from) })

	// Strict priority: the head of the first non-empty class goes, or
	// nothing does. A big IM waiting for budget isn't overtaken by small
	// presence frames.
	c := slices.IndexFunc(g.queues[:], func(q []*entry) bool { return len(q) > 0 })
	if c < 0 {
		return nil, wake
	}
	cl := Class(c)
	if !cl.reserved() && g.busy() {
		// Every class from here down is gated; only Observe clears it.
		return nil, wake
	}
	head := g.queues[c][0]
	limit := g.limit(cl)
	if g.used(now)+head.air > limit {
		return nil, earlier(wake, g.fitsAt(now, head.air, limit))
	}
	if g.hasQueue && g.qFree <= 0 {
		probe := g.qAt
		if g.lastRelease.After(probe) {
			probe = g.lastRelease
		}
		probe = probe.Add(g.probeAfter)
		if now.Before(probe) {
			return nil, earlier(wake, probe)
		}
	}
	g.queues[c] = slices.Delete(g.queues[c], 0, 1)
	head.t.e = nil
	g.seq++
	head.seq = g.seq
	g.ledger = append(g.ledger, release{at: now, air: head.air, seq: g.seq})
	if g.qFree > 0 {
		g.qFree--
	}
	g.lastRelease = now
	return head, time.Time{}
}

// sent records the result of sending e. A failed send's airtime is
// refunded: the radio didn't transmit it.
func (g *Governor) sent(e *entry, err error) {
	g.mu.Lock()
	c := e.item.Class
	if err != nil {
		g.counts[c].Failed++
		g.ledger = slices.DeleteFunc(g.ledger, func(r release) bool { return r.seq == e.seq })
	} else {
		g.counts[c].Sent++
	}
	g.mu.Unlock()
	e.t.finish(err)
}

// Run releases items until ctx ends. Then every item still queued ends
// with ErrClosed, and later Enqueues get ErrClosed. Run may be called
// once.
func (g *Governor) Run(ctx context.Context) {
	g.mu.Lock()
	if g.running {
		g.mu.Unlock()
		panic("airtime: Run called twice")
	}
	g.running = true
	g.mu.Unlock()
	defer close(g.done)

	var timer Timer
	var syncs []chan struct{}
	for ctx.Err() == nil {
		now := g.clock.Now()
		e, wake := g.next(now)
		if e != nil {
			g.sent(e, e.item.Send(ctx))
			continue
		}
		for _, s := range syncs {
			close(s)
		}
		syncs = nil
		if timer != nil {
			timer.Stop()
			timer = nil
		}
		if !wake.IsZero() {
			timer = g.clock.AfterFunc(wake.Sub(now), g.poke)
		}
		select {
		case <-ctx.Done():
		case <-g.kick:
		case s := <-g.syncCh:
			syncs = append(syncs, s)
		}
	}
	if timer != nil {
		timer.Stop()
	}
	g.shutdown()
	for _, s := range syncs {
		close(s)
	}
}

func (g *Governor) shutdown() {
	g.mu.Lock()
	g.closed = true
	var left []*Ticket
	for c := range g.queues {
		for _, e := range g.queues[c] {
			e.t.e = nil
			left = append(left, e.t)
		}
		g.queues[c] = nil
	}
	g.mu.Unlock()
	for _, t := range left {
		t.finish(ErrClosed)
	}
}

// Status is a snapshot of the queues, the budget and the last telemetry.
func (g *Governor) Status() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clock.Now()
	s := Status{
		Counts:         g.counts,
		DutyCycle:      g.dutyCycle,
		Budget:         g.budget,
		Used:           g.used(now),
		LocalUsed:      g.localUsed(now),
		FromRadio:      g.hasTx && now.Sub(g.txAt) < Window,
		Busy:           g.busy(),
		HasChannelUtil: g.hasUtil,
		ChannelUtil:    g.util,
		HasAirUtilTx:   g.hasTx,
		AirUtilTx:      g.txPct,
		HasQueue:       g.hasQueue,
		QueueFree:      g.qFree,
		QueueMax:       g.qMax,
		LastTelemetry:  g.lastTelem,
	}
	for c, q := range g.queues {
		s.Queued[c] = len(q)
	}
	s.Remaining = max(s.Budget-s.Used, 0)
	return s
}
