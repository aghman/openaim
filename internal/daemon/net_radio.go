package daemon

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aghman/openaim/internal/airtime"
	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/identity"
	"github.com/aghman/openaim/internal/metrics"
	"github.com/aghman/openaim/internal/presence"
	"github.com/aghman/openaim/internal/router"
	"github.com/aghman/openaim/internal/transport/mesh"
	pb "github.com/aghman/openaim/internal/wirepb"
)

// The Meshtastic radio (design §6.2, docs/mesh.md): the daemon keeps one
// radio connected for its whole life, reconnecting with backoff when the
// link drops or the radio reboots. Frames go out through the airtime
// governor (radioState is the router's MeshSender), and frames that come
// in take the same inbound path as IP frames (handleFrameVia), with the
// arrival route the router acks by.
//
// Reachability is never learned from the radio's packets themselves: a
// frame's Meshtastic `from` is unauthenticated (design §7.1). Buddies' node
// numbers come only from REACH and PRESENCE bodies (updateReach,
// receiveControl), and the radio's NodeDB only says whether a node was
// heard recently (ReachTable.NodeDB), and when a buddy's node is heard
// after a quiet spell, so that what waited for it goes (nodeHeard).

// ChannelPSKLabel is hashed (SHA-256) into the OpenAIM channel's default
// PSK. See DefaultChannelPSK.
const ChannelPSKLabel = "openaim/v1/channel-psk"

// DefaultChannelPSK is the PSK the daemon gives the OpenAIM channel when it
// creates it on a radio: SHA-256("openaim/v1/channel-psk"), 32 bytes, the
// same for everyone. Meshtastic radios exchange broadcasts only on a
// channel whose name and PSK both match, so every OpenAIM user needs the
// same key to hear the others' broadcasts (the unknown-node fallback,
// broadcast ACKs, presence beacons). The key adds no secrecy, and none is
// needed: every OpenAIM frame is end-to-end encrypted and authenticated
// before it reaches the radio. It is public, like Meshtastic's well-known
// default channel key. docs/mesh.md has the reasoning;
// RadioOptions.ChannelPSK overrides it for a private group.
func DefaultChannelPSK() []byte {
	h := sha256.Sum256([]byte(ChannelPSKLabel))
	return h[:]
}

// Radio defaults.
const (
	// DefaultRadioReconnectMin and DefaultRadioReconnectMax bound the
	// backoff between attempts to (re)connect to the radio.
	DefaultRadioReconnectMin = time.Second
	DefaultRadioReconnectMax = time.Minute
	// radioSetupTimeout bounds opening the radio and setting up its channel.
	radioSetupTimeout = time.Minute
)

// RadioOptions configures the Meshtastic radio (NetworkOptions.Radio).
type RadioOptions struct {
	// Spec names the radio: a serial device (/dev/ttyUSB0, COM3) or
	// tcp:HOST[:PORT] (mesh.ParseSpec).
	Spec string
	// ChannelPSK is the PSK for the OpenAIM channel when the daemon has to
	// create it: 16 or 32 bytes; nil means DefaultChannelPSK. An existing
	// channel named OpenAIM is used as it is.
	ChannelPSK []byte
	// Config configures the mesh transport (PortNum, channel name, ...).
	Config mesh.RadioConfig
	// Open, if set, connects to the radio instead of mesh.OpenRadio(Spec)
	// (tests). It is called again for every reconnect.
	Open func(ctx context.Context, cfg mesh.RadioConfig) (*mesh.Radio, error)
	// ReconnectMin and ReconnectMax bound the reconnect backoff.
	ReconnectMin, ReconnectMax time.Duration
	// MeshTiming scales the router's mesh timeouts (router.MeshTiming);
	// zero values mean its defaults.
	MeshTiming router.MeshTiming
	// HeardWindow is how recently our radio must have heard a buddy's node
	// for the mesh DM path (router.ReachTable.HeardWindow).
	HeardWindow time.Duration
	// Airtime configures the governor. A zero Modem and Preset, and a zero
	// Region and DutyCycle, are taken from the radio's LoRa config when it
	// first connects.
	Airtime airtime.Config
}

// CheckChannelPSK checks a channel PSK's length (16 or 32 bytes).
func CheckChannelPSK(psk []byte) error {
	if len(psk) != 16 && len(psk) != 32 {
		return fmt.Errorf("%w: channel PSK must be 16 or 32 bytes, got %d", ErrInvalid, len(psk))
	}
	return nil
}

var errNoRadio = errors.New("daemon: no radio connected")

// radioState is the radio, kept connected, and the router's MeshSender
// over it. Its methods are safe for concurrent use.
type radioState struct {
	s   *netState
	o   RadioOptions
	log *slog.Logger

	framesIn, framesOut, sendFailures, ipOnlyDropped atomic.Uint64
	requestsOut                                      atomic.Uint64 // buddy requests sent by mesh
	reqs                                             meshRequests  // their mesh backoff (net_firstcontact.go)

	mu        sync.Mutex
	radio     *mesh.Radio // nil while down
	node      uint32      // our radio's node number, kept while down; 0 until first connected
	gov       *airtime.Governor
	since     time.Time
	connects  int
	lastErr   string
	channel   mesh.ChannelStatus
	chanErr   string
	dropped   uint64 // inbound frames radios that stopped dropped (mesh.Radio.DroppedFrames)
	regMetric bool
}

var _ router.MeshSender = (*radioState)(nil)

func newRadioState(s *netState, o RadioOptions) (*radioState, error) {
	if o.Open == nil {
		if _, err := mesh.ParseSpec(o.Spec); err != nil {
			return nil, err
		}
	}
	if o.ChannelPSK == nil {
		o.ChannelPSK = DefaultChannelPSK()
	} else if err := CheckChannelPSK(o.ChannelPSK); err != nil {
		return nil, err
	}
	if o.ReconnectMin <= 0 {
		o.ReconnectMin = DefaultRadioReconnectMin
	}
	if o.ReconnectMax <= 0 {
		o.ReconnectMax = DefaultRadioReconnectMax
	}
	o.ReconnectMax = max(o.ReconnectMax, o.ReconnectMin)
	rs := &radioState{s: s, o: o, log: s.log.With("part", "radio")}
	prior := o.Config.OnNodeHeard
	rs.o.Config.OnNodeHeard = func(node uint32, prev, last time.Time) {
		if prior != nil {
			prior(node, prev, last)
		}
		rs.nodeHeard(node, prev, last)
	}
	return rs, nil
}

func (rs *radioState) current() *mesh.Radio {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.radio
}

func (rs *radioState) governor() *airtime.Governor {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.gov
}

// myNode is our radio's node number for REACH and PRESENCE: the last one
// known, so a short disconnect doesn't tell buddies we have no radio; 0
// without a radio, and until it first connects.
func (rs *radioState) myNode() uint32 {
	if rs == nil {
		return 0
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.node
}

// nodeDB backs ReachTable.NodeDB with the radio's NodeDB (unauthenticated:
// it only decides whether the DM path is worth the airtime).
func (rs *radioState) nodeDB(node uint32) (time.Time, int, bool) {
	r := rs.current()
	if r == nil {
		return time.Time{}, -1, false
	}
	ns, ok := r.Node(node)
	return ns.LastHeard, ns.HopsAway, ok
}

// nodeHeard is the radio's OnNodeHeard (mesh.RadioConfig): when the radio
// hears a buddy's node (theirs by an authenticated hint) after a quiet
// spell of HeardWindow or more, or for the first time, their mesh route
// goes from MeshNotHeard to MeshHeard, and the messages that waited for
// the DM path go now (Router.MeshRouteChanged). For every other packet it
// returns at once (ReachTable.NodeHeard). The radio connecting needs none
// of this: RadioChanged flushes every buddy then, with the NodeDB the
// radio starts with.
func (rs *radioState) nodeHeard(node uint32, prev, last time.Time) {
	for _, id := range rs.s.rch.NodeHeard(node, prev, last, rs.s.n.now()) {
		rs.log.Debug("heard a buddy's node; flushing their queue", "buddy", id, "node", nodeID(node))
		rs.s.rt.MeshRouteChanged(id)
	}
}

// ---- the router's MeshSender

// Available reports whether the radio is connected.
func (rs *radioState) Available() bool {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.radio != nil && rs.gov != nil
}

// trafficClass is the governor class of the frames a router call carries:
// ACKs after IMs (design §6.2); everything else the outbox holds goes as IM.
func trafficClass(ctx context.Context) airtime.Class {
	if router.MeshTrafficOf(ctx) == router.MeshAck {
		return airtime.Ack
	}
	return airtime.IM
}

// Broadcast sends frames on the OpenAIM channel, each released by the
// airtime governor in turn.
func (rs *radioState) Broadcast(ctx context.Context, frames [][]byte) error {
	g := rs.governor()
	if g == nil {
		return errNoRadio
	}
	c := trafficClass(ctx)
	for _, f := range frames {
		err := g.Submit(ctx, airtime.Item{Class: c, Size: len(f), Send: func(sctx context.Context) error {
			r := rs.current()
			if r == nil {
				return errNoRadio
			}
			return rs.sent(r.Broadcast(sctx, f))
		}})
		if err != nil {
			return err
		}
	}
	return nil
}

// SendDM sends frames as DMs to node with the firmware's want_ack, one at a
// time: each is released by the airtime governor (its size counting the
// PKC overhead), then waited for. It stops at the first frame the firmware
// couldn't get acked; the rest would likely fail the same way.
func (rs *radioState) SendDM(ctx context.Context, node uint32, frames [][]byte) ([]bool, error) {
	acked := make([]bool, len(frames))
	g := rs.governor()
	if g == nil {
		return acked, errNoRadio
	}
	c := trafficClass(ctx)
	for i, f := range frames {
		// Written by Send before the ticket is done, read after Submit
		// returns: the ticket's channel orders the two.
		var dm *mesh.PendingDM
		err := g.Submit(ctx, airtime.Item{Class: c, Size: len(f) + airtime.PKCOverhead, Send: func(sctx context.Context) error {
			r := rs.current()
			if r == nil {
				return errNoRadio
			}
			d, err := r.StartDM(sctx, node, f)
			dm = d
			return rs.sent(err)
		}})
		if err != nil {
			return acked, err
		}
		res, err := dm.Wait(ctx)
		if err != nil {
			return acked, err
		}
		if res.Status != mesh.DMDelivered {
			rs.log.Debug("mesh DM not acked", "node", nodeID(node), "status", res.Status, "reason", res.Reason)
			return acked, nil
		}
		acked[i] = true
	}
	return acked, nil
}

// sent counts one frame handed to the radio, or a failure.
func (rs *radioState) sent(err error) error {
	if err != nil {
		rs.sendFailures.Add(1)
	} else {
		rs.framesOut.Add(1)
	}
	return err
}

// ---- the connection

// run keeps the radio connected until ctx ends.
func (rs *radioState) run(ctx context.Context) {
	defer rs.s.wg.Done()
	backoff := rs.o.ReconnectMin
	for ctx.Err() == nil {
		r, err := rs.open(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			rs.mu.Lock()
			rs.lastErr = err.Error()
			rs.mu.Unlock()
			rs.log.Info("can't connect to the radio; retrying", "radio", rs.o.Spec, "in", backoff, "err", err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(2*backoff, rs.o.ReconnectMax)
			continue
		}
		start := time.Now()
		framesDone := make(chan struct{})
		go func() {
			defer close(framesDone)
			rs.inbound(r)
		}()
		stop := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				r.Close()
			case <-stop:
			}
		}()
		rs.up(ctx, r)
		rs.health(r)
		close(stop)
		<-framesDone
		rs.down(r)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) >= rs.o.ReconnectMax {
			backoff = rs.o.ReconnectMin // it was up a good while: not a flapping radio
		}
		if !sleepCtx(ctx, backoff) {
			return
		}
		backoff = min(2*backoff, rs.o.ReconnectMax)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// open connects to the radio and makes sure it has the OpenAIM channel.
func (rs *radioState) open(ctx context.Context) (*mesh.Radio, error) {
	ctx, cancel := context.WithTimeout(ctx, radioSetupTimeout)
	defer cancel()
	var r *mesh.Radio
	var err error
	if rs.o.Open != nil {
		r, err = rs.o.Open(ctx, rs.o.Config)
	} else {
		r, err = mesh.OpenRadio(ctx, rs.o.Spec, rs.o.Config)
	}
	if err != nil {
		return nil, err
	}
	ch, err := r.EnsureChannel(ctx, mesh.ChannelOptions{Create: true, PSK: rs.o.ChannelPSK})
	rs.mu.Lock()
	rs.channel, rs.chanErr = ch, ""
	if err != nil {
		rs.chanErr = err.Error()
	}
	rs.mu.Unlock()
	switch {
	case err != nil && (r.Err() != nil || ctx.Err() != nil):
		// The radio went away (or rebooted) meanwhile.
		r.Close()
		return nil, err
	case err != nil:
		// DMs still work without the channel; Warnings says it is missing.
		rs.log.Warn("can't set up the OpenAIM channel on the radio; broadcasts won't work", "err", err)
	case ch.Created:
		rs.log.Info("created the OpenAIM channel on the radio", "slot", ch.Index)
	}
	return r, nil
}

// up makes a freshly connected radio the current one: the governor starts
// (at the first connect, configured from the radio's region and modem
// preset), the router flushes, and buddies learn our node number if it is
// new.
func (rs *radioState) up(ctx context.Context, r *mesh.Radio) {
	tel := r.Telemetry()
	rs.mu.Lock()
	if rs.gov == nil {
		g, err := airtime.New(rs.airtimeConfig(tel))
		if err != nil {
			rs.log.Warn("airtime governor: using the defaults", "err", err)
			g, _ = airtime.New(airtime.Config{Clock: rs.o.Airtime.Clock})
		}
		rs.gov = g
		rs.s.wg.Go(func() { g.Run(rs.s.ctx) })
	}
	g := rs.gov
	newNode := rs.node != r.MyNodeNum()
	rs.radio, rs.node, rs.since, rs.lastErr = r, r.MyNodeNum(), time.Now(), ""
	rs.connects++
	reg := !rs.regMetric
	rs.regMetric = true
	rs.mu.Unlock()
	if reg {
		g.RegisterMetrics(rs.s.n.met.reg)
	}
	g.Observe(telemetryOf(tel, true))
	rs.log.Info("radio connected", "radio", rs.o.Spec, "node", nodeID(r.MyNodeNum()), "region", tel.Region,
		"preset", tel.ModemPreset)
	for _, w := range r.Warnings(rs.identities()...) {
		rs.log.Warn("radio setup: "+w.Message, "code", w.Code)
	}
	if err := rs.s.rt.RadioChanged(ctx); err != nil && ctx.Err() == nil {
		rs.log.Warn("flushing queues for the radio", "err", err)
	}
	if newNode {
		// Our PRESENCE (and so our beacons) and our REACH (reachBody)
		// name the node now.
		if err := rs.s.pres.SetMeshNode(r.MyNodeNum()); err != nil && !errors.Is(err, presence.ErrClosed) {
			rs.log.Warn("advertising our radio's node", "err", err)
		}
		rs.s.announceSoon()
	}
	rs.s.n.setBeaconSink(BeaconSinkFunc(rs.sendBeacon))
}

// identities are what the radio's node name mustn't contain.
func (rs *radioState) identities() []string { return []string{rs.s.n.cfg.DisplayName} }

func (rs *radioState) airtimeConfig(tel mesh.Telemetry) airtime.Config {
	c := rs.o.Airtime
	if c.Modem.SpreadingFactor == 0 && c.Preset == "" {
		c.Preset = airtime.LongFast
		if p := airtime.Preset(tel.ModemPreset.String()); tel.UsePreset {
			if _, ok := p.Modem(); ok {
				c.Preset = p
			}
		}
	}
	if c.Region == "" && c.DutyCycle == 0 {
		c.Region = tel.Region.String()
	}
	return c
}

// telemetryOf is the governor's view of the radio's telemetry: the channel
// figures once the radio has reported them, and the queue if asked for
// (and known).
func telemetryOf(t mesh.Telemetry, queue bool) airtime.Telemetry {
	var a airtime.Telemetry
	if !t.MetricsAt.IsZero() {
		a.HasChannelUtil, a.ChannelUtil = true, float64(t.ChannelUtilization)
		a.HasAirUtilTx, a.AirUtilTx = true, float64(t.AirUtilTx)
	}
	if queue && !t.QueueAt.IsZero() {
		a.HasQueue, a.QueueFree, a.QueueMax = true, int(t.QueueFree), int(t.QueueMaxlen)
	}
	return a
}

// health feeds the radio's telemetry to the governor until the radio stops.
func (rs *radioState) health(r *mesh.Radio) {
	for e := range r.Health() {
		switch e.Kind {
		case mesh.HealthTelemetry:
			if g := rs.governor(); g != nil {
				g.Observe(telemetryOf(e.Telemetry, false))
			}
		case mesh.HealthQueue:
			if g := rs.governor(); g != nil {
				g.Observe(airtime.Telemetry{HasQueue: true, QueueFree: int(e.Telemetry.QueueFree),
					QueueMax: int(e.Telemetry.QueueMaxlen)})
			}
		case mesh.HealthRebooted:
			rs.log.Info("the radio rebooted; reconnecting")
		case mesh.HealthDisconnected:
			if e.Err != nil {
				rs.mu.Lock()
				rs.lastErr = e.Err.Error()
				rs.mu.Unlock()
			}
		}
	}
}

// down forgets a radio that stopped, and tells the router.
func (rs *radioState) down(r *mesh.Radio) {
	rs.mu.Lock()
	if rs.radio == r {
		rs.radio = nil
	}
	rs.dropped += r.DroppedFrames.Load()
	rs.mu.Unlock()
	rs.s.n.setBeaconSink(nil) // until it is back
	if rs.s.ctx.Err() != nil {
		return
	}
	rs.log.Info("radio disconnected", "radio", rs.o.Spec, "err", r.Err())
	if err := rs.s.rt.RadioChanged(rs.s.ctx); err != nil && rs.s.ctx.Err() == nil {
		rs.log.Warn("flushing queues after the radio went", "err", err)
	}
}

// inbound takes every frame from the radio until it stops, along the same
// path as frames from IP sessions. How a frame arrived (a DM to our node or
// a broadcast) decides how the router acks it (design §8.8). Its
// Meshtastic sender is never used: it is unauthenticated (design §7.1).
func (rs *radioState) inbound(r *mesh.Radio) {
	ctx := context.Background() // finish each frame even while stopping
	for f := range r.Frames() {
		rs.framesIn.Add(1)
		b := f.Frame
		via := router.ViaMeshDM
		if f.Broadcast() {
			via = router.ViaMeshBroadcast
		}
		if len(b) > 0 && b[0]>>5 == frame.Version {
			switch frame.Kind(b[0] & 0x1F) {
			case frame.KindBeacon:
				// Authenticated by the buddy's presence and beacon keys;
				// counted in openaim_beacons_received_total.
				_ = rs.s.n.handleBeaconFrame(b, rs.s.n.now())
				continue
			case frame.KindDataIP, frame.KindFirstContactIP:
				// IP-layout frames never travel on the mesh (design §8.3).
				rs.ipOnlyDropped.Add(1)
				continue
			}
		}
		if _, err := rs.s.n.handleFrameVia(ctx, "mesh", "", via, b); err != nil {
			rs.log.Debug("dropped an inbound mesh frame", "via", via, "hops", f.HopsAway, "err", err)
		}
	}
}

// beaconStaleAfter drops a beacon that waited this long for airtime: the
// presence it carries is old news by then, and the next one replaces it.
const beaconStaleAfter = 5 * time.Minute

// sendBeacon is the beacon scheduler's sink while the radio is connected
// (setBeaconSink in up): the governor releases it as airtime.Presence,
// after IMs and ACKs, keyed so a newer beacon takes a queued one's place,
// and it goes out by Radio.Broadcast. It waits while ctx lasts; a beacon
// still waiting for airtime then stays queued and returns nil.
func (rs *radioState) sendBeacon(ctx context.Context, b []byte) error {
	g := rs.governor()
	if g == nil {
		return errNoRadio
	}
	b = append([]byte(nil), b...)
	t := g.Enqueue(airtime.Item{Class: airtime.Presence, Key: "beacon", Size: len(b), StaleAfter: beaconStaleAfter,
		Send: func(sctx context.Context) error {
			r := rs.current()
			if r == nil {
				return errNoRadio
			}
			return rs.sent(r.Broadcast(sctx, b))
		}})
	select {
	case <-t.Done():
		return t.Err()
	case <-ctx.Done():
		return nil
	}
}

// beaconMeshHint records the node number from a buddy's authenticated
// beacon heard at at, as a PRESENCE body's (MeshHintFromPresence). The
// beacon's own timestamp isn't passed on, so the hint is ordered by when
// it was heard: a beacon is the newest from its buddy (the receiver drops
// older ones), so that is close.
func (s *netState) beaconMeshHint(buddyID int64, node uint32, at time.Time) {
	in := frame.Inner{Type: frame.Presence, Time: frame.Timestamp(at)}
	h := router.MeshHintFromPresence(&pb.Presence{MyMeshNode: node}, in, 0)
	if err := s.rch.UpdateMesh(buddyID, router.FromPresence, h, at); err != nil && !errors.Is(err, router.ErrStaleHint) {
		s.log.Debug("mesh hint from a beacon", "err", err)
	}
}

// meshHeardLive tells presence that buddy k is there now: a message of
// theirs was just delivered over the mesh (presence.Tracker.HeardLive).
// Only a delivered message counts, never a duplicate, so a recorded frame
// played back proves nothing; and only one sealed within BeaconLiveSkew of
// our clock, as for beacons: the router sends a message's stored frames
// however late, so an old one only says the buddy was there once. A
// buddy who dropped off IP and goes on talking over the radio isn't shown
// offline at the end of the door-close grace, nor at the heartbeat
// timeout, before their next beacon. It reports whether the message was
// proof of life: then a PRESENCE body in it is applied as a beacon's is
// (receiveControl).
func (s *netState) meshHeardLive(k identity.PublicKey, in frame.Inner) bool {
	skew := s.n.now().Sub(frame.TimeOf(in.Time))
	if skew > BeaconLiveSkew || skew < -BeaconLiveSkew {
		return false
	}
	if err := s.pres.HeardLive(k); err != nil && !errors.Is(err, presence.ErrNotAccepted) && !errors.Is(err, presence.ErrClosed) {
		s.log.Debug("proof of life from the mesh", "buddy", k.KeyID(), "err", err)
	}
	return true
}

// ---- status and metrics

// RadioStatus is the radio's state, for status.
type RadioStatus struct {
	Spec      string
	Connected bool
	// Node is our radio's node number (kept while disconnected); 0 until
	// it first connected.
	Node      uint32
	Since     time.Time // when it last connected; zero if never
	Connects  int       // successful connections since start
	LastError string    // why the last connection attempt failed or ended

	Region      string
	ModemPreset string
	HopLimit    uint32
	// The radio's own telemetry; TelemetryAt is zero until it reports.
	ChannelUtilization, AirUtilTx float32
	TelemetryAt                   time.Time
	QueueFree, QueueMaxlen        uint32

	Channel        bool // the OpenAIM channel is on the radio
	ChannelIndex   uint32
	ChannelCreated bool // the daemon created it when it last connected
	ChannelError   string
	Nodes          int // nodes in the radio's NodeDB

	Warnings []mesh.Warning
	// Airtime is the governor's state, once the radio first connected.
	Airtime *airtime.Status

	FramesIn, FramesOut, SendFailures, DroppedFrames uint64
}

// Radio reports the radio's state, or nil when the daemon runs without one.
func (n *Node) Radio() *RadioStatus {
	if n.net == nil || n.net.radio == nil {
		return nil
	}
	rs := n.net.radio
	rs.mu.Lock()
	st := &RadioStatus{Spec: rs.o.Spec, Node: rs.node, Since: rs.since, Connects: rs.connects, LastError: rs.lastErr,
		ChannelError: rs.chanErr, DroppedFrames: rs.dropped}
	r, g, ch := rs.radio, rs.gov, rs.channel
	rs.mu.Unlock()
	st.FramesIn, st.FramesOut, st.SendFailures = rs.framesIn.Load(), rs.framesOut.Load(), rs.sendFailures.Load()
	if g != nil {
		a := g.Status()
		st.Airtime = &a
	}
	if r == nil {
		return st
	}
	st.Connected = true
	st.DroppedFrames += r.DroppedFrames.Load()
	tel := r.Telemetry()
	st.Region, st.ModemPreset, st.HopLimit = tel.Region.String(), tel.ModemPreset.String(), tel.HopLimit
	st.ChannelUtilization, st.AirUtilTx, st.TelemetryAt = tel.ChannelUtilization, tel.AirUtilTx, tel.MetricsAt
	st.QueueFree, st.QueueMaxlen = tel.QueueFree, tel.QueueMaxlen
	st.ChannelIndex, st.Channel = r.ChannelIndex()
	st.ChannelCreated = st.Channel && ch.Created && ch.Index == st.ChannelIndex
	st.Nodes = len(r.Nodes())
	st.Warnings = r.Warnings(rs.identities()...)
	return st
}

// registerMetrics adds the radio's own metrics. The governor's
// (openaim_airtime_*, openaim_radio_channel_utilization_percent, ...) are
// added when it starts, at the first connect.
func (rs *radioState) registerMetrics(r *metrics.Registry) {
	r.GaugeFunc("openaim_radio_connected", "1 while the Meshtastic radio is connected.", func() float64 {
		if rs.current() != nil {
			return 1
		}
		return 0
	})
	r.CounterFunc("openaim_radio_connects_total", "Connections to the radio (the first and every reconnect).", func() uint64 {
		rs.mu.Lock()
		defer rs.mu.Unlock()
		return uint64(rs.connects)
	})
	r.CounterFunc("openaim_mesh_frames_in_total", "OpenAIM frames received from the radio.", rs.framesIn.Load)
	r.CounterFunc("openaim_mesh_frames_out_total", "OpenAIM frames handed to the radio (DMs and broadcasts).", rs.framesOut.Load)
	r.CounterFunc("openaim_mesh_send_failures_total", "Frames the radio refused, or the link failed to take.", rs.sendFailures.Load)
	r.CounterFunc("openaim_mesh_ip_frames_dropped_total", "IP-layout frames received on the mesh, where they never belong (dropped).",
		rs.ipOnlyDropped.Load)
	rs.registerRequestMetrics(r)
}

// nodeID is a node number as Meshtastic shows it: !a1b2c3d4.
func nodeID(n uint32) string { return fmt.Sprintf("!%08x", n) }
