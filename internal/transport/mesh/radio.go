package mesh

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/aghman/openaim/internal/meshpb"
)

// Defaults for RadioConfig (design §6.2).
const (
	// CanonicalFrameSize is the mesh frame size every OpenAIM frame fits in:
	// 233 B of Meshtastic payload minus headroom for PKC and PortNum overhead.
	CanonicalFrameSize = 200
	// DefaultPortNum is the private-application PortNum OpenAIM uses until it
	// has an official one (design Q8).
	DefaultPortNum = pb.PortNum_PRIVATE_APP
	// DefaultChannelName is the dedicated broadcast channel's name.
	DefaultChannelName = "OpenAIM"

	defaultDMTimeout     = 3 * time.Minute
	defaultQueueTimeout  = 15 * time.Second
	defaultAdminTimeout  = 15 * time.Second
	defaultQueueBackoff  = 2 * time.Second
	defaultMinQueueFree  = 4
	defaultInboundBuffer = 256
	defaultHealthBuffer  = 64
)

var (
	// ErrFrameOversize: the frame is larger than RadioConfig.MaxFrame. It was
	// not sent.
	ErrFrameOversize = errors.New("mesh: frame larger than the mesh frame size")
	// ErrNoChannel: the OpenAIM channel isn't configured on the radio (see
	// EnsureChannel), so there is nowhere to broadcast.
	ErrNoChannel = errors.New("mesh: no OpenAIM channel on the radio")
	// ErrRadioClosed: the connection to the radio is gone. Reopen it.
	ErrRadioClosed = errors.New("mesh: radio connection closed")
	// ErrRebooted: the radio rebooted, so this session is dead (the firmware
	// forwards nothing until a new config handshake). Reopen it.
	ErrRebooted = errors.New("mesh: radio rebooted")
	// ErrNoQueueStatus: the radio didn't report queueing a packet in time.
	ErrNoQueueStatus = errors.New("mesh: no queue status from radio")
	// ErrBadDestination: a DM to broadcast, node 0 or our own node.
	ErrBadDestination = errors.New("mesh: bad DM destination")
)

// QueueError: the radio refused a packet (QueueStatus.res != 0) for a reason
// other than a full TX queue, e.g. TX disabled. The packet was not sent.
type QueueError struct{ Res int32 }

func (e *QueueError) Error() string {
	return fmt.Sprintf("mesh: radio refused packet (queue res %d)", e.Res)
}

// NakError: the radio NAKed a packet before sending it, e.g. TOO_LARGE.
type NakError struct{ Reason pb.Routing_Error }

func (e *NakError) Error() string { return "mesh: radio NAK " + e.Reason.String() }

// RadioConfig configures a Radio. Zero fields take the defaults.
type RadioConfig struct {
	// PortNum carries OpenAIM frames; it must be in the private range 256–511.
	// Default PRIVATE_APP (256).
	PortNum pb.PortNum
	// MaxFrame is the largest frame Send accepts. Default CanonicalFrameSize.
	MaxFrame int
	// ChannelName is the broadcast channel's name. Default "OpenAIM".
	ChannelName string
	// DMOnPrimary sends DMs on the primary channel (index 0) instead of the
	// OpenAIM channel. The channel only matters when the radio lacks the
	// destination's public key and falls back from PKC to channel
	// encryption; then the destination must share that channel.
	DMOnPrimary bool
	// HopLimit for our packets; 0 = the radio's configured limit.
	HopLimit uint32
	// DMTimeout bounds how long SendDM waits for the firmware's final answer
	// (destination ack or NAK) after the radio has queued the frame. The
	// firmware retries by itself, so this should exceed its retry span.
	// Default 3 minutes.
	DMTimeout time.Duration
	// QueueTimeout bounds the wait for the radio's QueueStatus after handing
	// it a packet. Default 15 s.
	QueueTimeout time.Duration
	// MinQueueFree: don't hand the radio a packet while its last reported TX
	// queue had fewer free slots than this (relays, acks and the firmware's
	// own traffic share the queue). Default 4.
	MinQueueFree int
	// QueueBackoff: when the queue is low, wait this long after the last
	// QueueStatus before probing with one packet (the firmware reports the
	// queue only in answer to a packet). Default 2 s.
	QueueBackoff time.Duration
	// AdminTimeout bounds each admin request/response. Default 15 s.
	AdminTimeout time.Duration
	// InboundBuffer and HealthBuffer size the Frames and Health channels.
	// Frames that don't fit are dropped and counted (DroppedFrames); health
	// events that don't fit are dropped (Telemetry() has the latest).
	InboundBuffer int
	HealthBuffer  int
	// OnNodeHeard, if set, is called when the NodeDB's LastHeard for a
	// node other than ours moves forward (a packet from it, or a NodeInfo
	// with a newer last_heard), with the value before (zero: never heard)
	// and after. Not for the NodeDB the radio starts with. It runs on the
	// Radio's event loop, for every such packet: it must be quick, and
	// must not wait on the Radio (a DM's answer comes through that loop).
	// Like the NodeDB, it is unauthenticated.
	OnNodeHeard func(node uint32, prev, last time.Time)
}

func (c *RadioConfig) defaults() error {
	if c.PortNum == 0 {
		c.PortNum = DefaultPortNum
	}
	if c.PortNum < pb.PortNum_PRIVATE_APP || c.PortNum > pb.PortNum_MAX {
		return fmt.Errorf("mesh: PortNum %d outside the private range 256–511", c.PortNum)
	}
	if c.MaxFrame == 0 {
		c.MaxFrame = CanonicalFrameSize
	}
	if c.ChannelName == "" {
		c.ChannelName = DefaultChannelName
	}
	if c.DMTimeout == 0 {
		c.DMTimeout = defaultDMTimeout
	}
	if c.QueueTimeout == 0 {
		c.QueueTimeout = defaultQueueTimeout
	}
	if c.MinQueueFree == 0 {
		c.MinQueueFree = defaultMinQueueFree
	}
	if c.QueueBackoff == 0 {
		c.QueueBackoff = defaultQueueBackoff
	}
	if c.AdminTimeout == 0 {
		c.AdminTimeout = defaultAdminTimeout
	}
	if c.InboundBuffer == 0 {
		c.InboundBuffer = defaultInboundBuffer
	}
	if c.HealthBuffer == 0 {
		c.HealthBuffer = defaultHealthBuffer
	}
	return nil
}

// InboundFrame is one OpenAIM frame received on our PortNum.
type InboundFrame struct {
	Frame []byte
	// From is the Meshtastic sender node number. It is UNAUTHENTICATED (any
	// radio can claim any number): display and diagnostics only, never a
	// reachability hint (design §7.1).
	From uint32
	// To is our node number for a DM, BroadcastAddr for a broadcast.
	To uint32
	// Channel is the local channel index it arrived on.
	Channel uint32
	ID      uint32
	// HopStart is the sender's hop limit; HopLimit what was left on arrival.
	// HopsAway is HopStart-HopLimit, or -1 if the sender's firmware doesn't
	// set hop_start.
	HopStart uint32
	HopLimit uint32
	HopsAway int
	RxSNR    float32
	RxRSSI   int32
	// RxTime is the radio's receive time (whole seconds, from its clock) or,
	// if it has none, when we got it.
	RxTime time.Time
	// ViaMQTT: the packet came from an MQTT gateway rather than over the air.
	ViaMQTT bool
	// PKIEncrypted: a DM the firmware decrypted with PKC.
	PKIEncrypted bool
}

// Broadcast reports whether the frame was a broadcast rather than a DM to us.
func (f InboundFrame) Broadcast() bool { return f.To == BroadcastAddr }

// DMStatus is the outcome of one DM.
type DMStatus int

const (
	// DMTimedOut: no final routing response within DMTimeout (see Relayed).
	DMTimedOut DMStatus = iota
	// DMDelivered: the destination node acknowledged the frame.
	DMDelivered
	// DMFailed: the firmware gave up (NAK); Reason says why, e.g.
	// MAX_RETRANSMIT, NO_RESPONSE, TOO_LARGE, PKI_UNKNOWN_PUBKEY.
	DMFailed
)

func (s DMStatus) String() string {
	switch s {
	case DMDelivered:
		return "delivered"
	case DMFailed:
		return "failed"
	default:
		return "timed-out"
	}
}

// DMResult is what the firmware reported for one DM.
type DMResult struct {
	ID     uint32
	Status DMStatus
	Reason pb.Routing_Error // for DMFailed
	// AckFrom is the routing response's sender (unauthenticated).
	AckFrom uint32
	// Relayed: our radio heard a neighbour relay the frame (an implicit ack)
	// before any final answer.
	Relayed  bool
	SentAt   time.Time
	QueuedAt time.Time
	DoneAt   time.Time // zero for DMTimedOut
}

// Telemetry is the radio's view of the channel and its own load.
type Telemetry struct {
	// ChannelUtilization (percent of airtime the radio hears in use) and
	// AirUtilTx (percent of the last hour spent transmitting), from our own
	// node's DeviceMetrics or LocalStats. MetricsAt is zero until the first.
	ChannelUtilization float32
	AirUtilTx          float32
	MetricsAt          time.Time
	// LocalStats is the latest LocalStats from our node, or nil.
	LocalStats *pb.LocalStats

	// The last QueueStatus. QueueAt is zero until the first.
	QueueFree   uint32
	QueueMaxlen uint32
	QueueAt     time.Time

	// From the config snapshot.
	Region      pb.Config_LoRaConfig_RegionCode
	ModemPreset pb.Config_LoRaConfig_ModemPreset
	UsePreset   bool
	HopLimit    uint32
}

// NodeStatus is what the radio's NodeDB says about a node. It is the radio's
// unauthenticated view: fine for display and for "does the radio know this
// node's key", never for deciding where a buddy is (design §7.1).
type NodeStatus struct {
	Num       uint32
	LongName  string
	ShortName string
	// LastHeard is NodeInfo.last_heard, or the receive time of the latest
	// packet from the node, whichever is newer. Zero if never heard.
	LastHeard time.Time
	// HopsAway is -1 if unknown.
	HopsAway int
	// HasPublicKey: the radio knows the node's key, so DMs to it use PKC.
	HasPublicKey bool
}

// HealthKind says what a HealthEvent reports.
type HealthKind int

const (
	// HealthTelemetry: new DeviceMetrics or LocalStats from our node.
	HealthTelemetry HealthKind = iota
	// HealthQueue: a new QueueStatus.
	HealthQueue
	// HealthRebooted: the radio rebooted. The Radio closes; reopen it.
	HealthRebooted
	// HealthDisconnected: the connection is gone. Err says why (nil on a
	// clean close). It is the last event; Health is closed after it.
	HealthDisconnected
)

func (k HealthKind) String() string {
	switch k {
	case HealthTelemetry:
		return "telemetry"
	case HealthQueue:
		return "queue"
	case HealthRebooted:
		return "rebooted"
	default:
		return "disconnected"
	}
}

// HealthEvent is delivered on Radio.Health.
type HealthEvent struct {
	Kind      HealthKind
	At        time.Time
	Telemetry Telemetry
	Err       error
}

// Radio carries OpenAIM frames over a Meshtastic radio: one frame per packet
// on a private PortNum, as a DM with firmware want_ack or as a broadcast on
// the OpenAIM channel without (design §6.2, §8.8). It consumes the Client's
// events; don't read Client.Events yourself.
type Radio struct {
	c   *Client
	cfg RadioConfig

	frames chan InboundFrame
	health chan HealthEvent
	done   chan struct{}

	// DroppedFrames counts inbound frames discarded because Frames was full.
	DroppedFrames atomic.Uint64

	// sendMu serializes handing packets to the radio, so backpressure is
	// judged on an up-to-date queue status.
	sendMu sync.Mutex

	mu         sync.Mutex
	myNode     uint32
	chIndex    int32 // -1: no OpenAIM channel
	tel        Telemetry
	queueWake  chan struct{} // closed and replaced on each QueueStatus
	nodes      map[uint32]*NodeStatus
	admin      map[uint32]chan *pb.AdminMessage
	passkey    []byte
	passkeyAt  time.Time
	err        error
	closeOnce  sync.Once
	closedByUs bool
}

// NewRadio wraps a started Client.
func NewRadio(c *Client, cfg RadioConfig) (*Radio, error) {
	if err := cfg.defaults(); err != nil {
		return nil, err
	}
	snap := c.Snapshot()
	if snap.MyNodeNum() == 0 {
		return nil, errors.New("mesh: client has no node number (call Start first)")
	}
	r := &Radio{
		c:         c,
		cfg:       cfg,
		frames:    make(chan InboundFrame, cfg.InboundBuffer),
		health:    make(chan HealthEvent, cfg.HealthBuffer),
		done:      make(chan struct{}),
		myNode:    snap.MyNodeNum(),
		chIndex:   -1,
		queueWake: make(chan struct{}),
		nodes:     make(map[uint32]*NodeStatus),
		admin:     make(map[uint32]chan *pb.AdminMessage),
	}
	if ch := findChannel(&snap, cfg.ChannelName); ch != nil {
		r.chIndex = ch.GetIndex()
	}
	for _, n := range snap.Nodes {
		r.updateNode(n)
	}
	if self := snap.Self(); self != nil && self.GetDeviceMetrics() != nil {
		r.setDeviceMetrics(self.GetDeviceMetrics(), time.Now())
	}
	go r.loop()
	return r, nil
}

// Client returns the underlying client (for its Snapshot).
func (r *Radio) Client() *Client { return r.c }

// MyNodeNum is the local radio's node number.
func (r *Radio) MyNodeNum() uint32 { return r.myNode }

// MaxFrame is the largest frame Send accepts.
func (r *Radio) MaxFrame() int { return r.cfg.MaxFrame }

// PortNum is the PortNum frames travel on.
func (r *Radio) PortNum() pb.PortNum { return r.cfg.PortNum }

// ChannelIndex returns the OpenAIM channel's index, if the radio has one.
func (r *Radio) ChannelIndex() (uint32, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return uint32(r.chIndex), r.chIndex >= 0
}

// Frames delivers inbound frames on our PortNum. It is closed when the
// Radio stops.
func (r *Radio) Frames() <-chan InboundFrame { return r.frames }

// Health delivers telemetry, queue, reboot and disconnect events. It is
// closed after the HealthDisconnected event.
func (r *Radio) Health() <-chan HealthEvent { return r.health }

// Done is closed when the Radio has stopped: connection lost, radio
// rebooted, or Close. Err then says why.
func (r *Radio) Done() <-chan struct{} { return r.done }

// Err is why the Radio stopped: ErrRebooted, a connection error,
// ErrRadioClosed after a clean EOF, or nil after Close.
func (r *Radio) Err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

// Close disconnects from the radio and waits for the Radio to stop.
func (r *Radio) Close() error {
	r.mu.Lock()
	r.closedByUs = true
	r.mu.Unlock()
	err := r.c.Close()
	<-r.done
	return err
}

// Telemetry returns the latest telemetry.
func (r *Radio) Telemetry() Telemetry {
	r.mu.Lock()
	t := r.tel
	if t.LocalStats != nil {
		t.LocalStats = proto.Clone(t.LocalStats).(*pb.LocalStats)
	}
	r.mu.Unlock()
	snap := r.c.Snapshot()
	l := snap.LoRa()
	t.Region, t.ModemPreset, t.UsePreset, t.HopLimit = l.GetRegion(), l.GetModemPreset(), l.GetUsePreset(), l.GetHopLimit()
	return t
}

// Node looks a node up in the radio's NodeDB.
func (r *Radio) Node(num uint32) (NodeStatus, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n, ok := r.nodes[num]
	if !ok {
		return NodeStatus{}, false
	}
	return *n, true
}

// Nodes returns every node in the radio's NodeDB.
func (r *Radio) Nodes() []NodeStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]NodeStatus, 0, len(r.nodes))
	for _, n := range r.nodes {
		out = append(out, *n)
	}
	return out
}

// SendDM sends one frame to a node with firmware want_ack and waits for the
// firmware's answer: the destination's ack, a NAK, or DMTimeout. The error
// is non-nil only if the frame never reached the radio's TX queue (oversize,
// refused, connection gone) or ctx ended; then res says what is known.
func (r *Radio) SendDM(ctx context.Context, node uint32, frame []byte) (DMResult, error) {
	dm, err := r.StartDM(ctx, node, frame)
	if err != nil {
		return DMResult{}, err
	}
	return dm.Wait(ctx)
}

// PendingDM is a DM the radio has queued, awaiting the firmware's answer.
type PendingDM struct {
	r    *Radio
	p    *Pending
	once sync.Once
}

// StartDM hands one frame to the radio as a DM to node with firmware
// want_ack, and returns once the radio has queued it (or NAKed it first).
// It doesn't wait for the destination's ack: call Wait for that. This lets
// a caller that paces the radio (the airtime governor) release the next
// frame while the firmware is still retrying this one. The error is as for
// SendDM's.
func (r *Radio) StartDM(ctx context.Context, node uint32, frame []byte) (*PendingDM, error) {
	if node == BroadcastAddr || node == 0 || node == r.myNode {
		return nil, fmt.Errorf("%w: %08x", ErrBadDestination, node)
	}
	if len(frame) > r.cfg.MaxFrame {
		return nil, fmt.Errorf("%w: %d > %d bytes", ErrFrameOversize, len(frame), r.cfg.MaxFrame)
	}
	ch := uint32(0)
	if idx, ok := r.ChannelIndex(); ok && !r.cfg.DMOnPrimary {
		ch = idx
	}
	p, err := r.submit(ctx, SendRequest{
		To: node, Channel: ch, PortNum: r.cfg.PortNum, Payload: frame, WantAck: true, HopLimit: r.cfg.HopLimit,
	})
	if err != nil {
		return nil, err
	}
	return &PendingDM{r: r, p: p}, nil
}

// Wait waits for the firmware's answer to the DM: the destination's ack, a
// NAK, or DMTimeout. The error is non-nil only if ctx ended or the Radio
// stopped first; the result then says what is known. Call it once.
func (d *PendingDM) Wait(ctx context.Context) (DMResult, error) {
	r, p := d.r, d.p
	defer d.Close()
	timer := time.NewTimer(r.cfg.DMTimeout)
	defer timer.Stop()
	var werr error
	select {
	case <-p.Final():
	case <-timer.C:
	case <-ctx.Done():
		werr = ctx.Err()
	case <-r.done:
		werr = r.stopErr()
	}
	res := p.Result()
	out := DMResult{
		ID: res.ID, SentAt: res.SentAt, QueuedAt: res.QueuedAt,
		Relayed: res.Ack == AckImplicit,
	}
	switch res.Final {
	case AckDestination:
		out.Status, out.AckFrom, out.DoneAt = DMDelivered, res.FinalFrom, res.FinalAt
	case AckNak:
		out.Status, out.Reason, out.AckFrom, out.DoneAt = DMFailed, res.FinalReason, res.FinalFrom, res.FinalAt
	}
	return out, werr
}

// Close stops tracking the DM without waiting for its answer. Wait calls
// it; call it only for a PendingDM that won't be waited for.
func (d *PendingDM) Close() { d.once.Do(func() { d.r.c.Forget(d.p) }) }

// SendDMs sends frames to node one at a time, stopping at the first frame
// that isn't delivered. It returns the results so far.
func (r *Radio) SendDMs(ctx context.Context, node uint32, frames [][]byte) ([]DMResult, error) {
	out := make([]DMResult, 0, len(frames))
	for _, f := range frames {
		res, err := r.SendDM(ctx, node, f)
		if err != nil {
			return out, err
		}
		out = append(out, res)
		if res.Status != DMDelivered {
			break
		}
	}
	return out, nil
}

// SendDMNoAck sends one frame to a node as a DM without want_ack, and
// returns once the radio has queued it. Nothing confirms reception, and
// the destination's firmware sends nothing back: it is for frames whose
// recipient must spend no airtime on them, as a first contact from a
// stranger (design §7.5). The error is as for SendDM's.
func (r *Radio) SendDMNoAck(ctx context.Context, node uint32, frame []byte) error {
	if node == BroadcastAddr || node == 0 || node == r.myNode {
		return fmt.Errorf("%w: %08x", ErrBadDestination, node)
	}
	if len(frame) > r.cfg.MaxFrame {
		return fmt.Errorf("%w: %d > %d bytes", ErrFrameOversize, len(frame), r.cfg.MaxFrame)
	}
	ch := uint32(0)
	if idx, ok := r.ChannelIndex(); ok && !r.cfg.DMOnPrimary {
		ch = idx
	}
	p, err := r.submit(ctx, SendRequest{To: node, Channel: ch, PortNum: r.cfg.PortNum, Payload: frame, HopLimit: r.cfg.HopLimit})
	if err != nil {
		return err
	}
	r.c.Forget(p)
	if res := p.Result(); res.Ack == AckNak {
		return &NakError{Reason: res.Reason}
	}
	return nil
}

// Broadcast sends one frame on the OpenAIM channel without want_ack. It
// returns once the radio has queued it; nothing confirms reception.
func (r *Radio) Broadcast(ctx context.Context, frame []byte) error {
	if len(frame) > r.cfg.MaxFrame {
		return fmt.Errorf("%w: %d > %d bytes", ErrFrameOversize, len(frame), r.cfg.MaxFrame)
	}
	idx, ok := r.ChannelIndex()
	if !ok {
		return ErrNoChannel
	}
	p, err := r.submit(ctx, SendRequest{
		To: BroadcastAddr, Channel: idx, PortNum: r.cfg.PortNum, Payload: frame, HopLimit: r.cfg.HopLimit,
	})
	if err != nil {
		return err
	}
	r.c.Forget(p)
	if res := p.Result(); res.Ack == AckNak {
		return &NakError{Reason: res.Reason}
	}
	return nil
}

// BroadcastAll broadcasts frames in order, stopping at the first error.
func (r *Radio) BroadcastAll(ctx context.Context, frames [][]byte) error {
	for _, f := range frames {
		if err := r.Broadcast(ctx, f); err != nil {
			return err
		}
	}
	return nil
}

// submit hands a packet to the radio once its TX queue has room, and waits
// for the radio to queue it (or NAK it first, as for TOO_LARGE). A packet
// refused because the queue is full is retried after a backoff, with a new
// ID, until ctx ends. The caller must Forget the returned Pending.
func (r *Radio) submit(ctx context.Context, req SendRequest) (*Pending, error) {
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	for {
		if err := r.waitQueueRoom(ctx); err != nil {
			return nil, err
		}
		p, err := r.c.Send(req)
		if err != nil {
			if stop := r.stopErr(); stop != nil {
				return nil, stop
			}
			return nil, err
		}
		timer := time.NewTimer(r.cfg.QueueTimeout)
		select {
		case <-p.Queued():
			timer.Stop()
			select {
			case <-p.Done():
				// A NAK arrived too (the firmware may NAK and report the
				// queue for the same packet): the NAK says more.
				if p.Result().Ack == AckNak {
					return p, nil
				}
			default:
			}
			res := p.Result()
			r.noteQueue(res.QueuedAt, res.QueueFree, res.QueueMaxlen)
			if res.QueueRes == 0 {
				return p, nil
			}
			r.c.Forget(p)
			if res.QueueFree == 0 {
				continue // full: back off and retry
			}
			return nil, &QueueError{Res: res.QueueRes}
		case <-p.Done():
			timer.Stop()
			return p, nil // NAKed before queueing
		case <-timer.C:
			r.c.Forget(p)
			return nil, ErrNoQueueStatus
		case <-ctx.Done():
			timer.Stop()
			r.c.Forget(p)
			return nil, ctx.Err()
		case <-r.done:
			timer.Stop()
			r.c.Forget(p)
			return nil, r.stopErr()
		}
	}
}

// waitQueueRoom blocks while the radio's last reported TX queue is below
// MinQueueFree, until a newer status or QueueBackoff after the last one
// (then one probe packet may go). The firmware reports its queue only in
// answer to a packet, so a probe is how we learn it has drained.
func (r *Radio) waitQueueRoom(ctx context.Context) error {
	for {
		r.mu.Lock()
		free, at, wake := r.tel.QueueFree, r.tel.QueueAt, r.queueWake
		r.mu.Unlock()
		if at.IsZero() || int(free) >= r.cfg.MinQueueFree {
			return nil
		}
		wait := r.cfg.QueueBackoff - time.Since(at)
		if wait <= 0 {
			return nil
		}
		timer := time.NewTimer(wait)
		select {
		case <-wake:
			timer.Stop()
		case <-timer.C:
			return nil
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-r.done:
			timer.Stop()
			return r.stopErr()
		}
	}
}

func (r *Radio) noteQueue(at time.Time, free, maxlen uint32) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if at.Before(r.tel.QueueAt) {
		return false
	}
	r.tel.QueueFree, r.tel.QueueMaxlen, r.tel.QueueAt = free, maxlen, at
	close(r.queueWake)
	r.queueWake = make(chan struct{})
	return true
}

// stopErr is the error for operations after the Radio stopped, or nil.
func (r *Radio) stopErr() error {
	select {
	case <-r.done:
	default:
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	return ErrRadioClosed
}

// loop consumes the client's events until the connection closes.
func (r *Radio) loop() {
	var rebooted bool
	for ev := range r.c.Events() {
		switch e := ev.(type) {
		case PacketEvent:
			r.onPacket(e.At, e.Packet)
		case QueueStatusEvent:
			if r.noteQueue(e.At, e.Status.GetFree(), e.Status.GetMaxlen()) {
				r.emitHealth(HealthEvent{Kind: HealthQueue, At: e.At, Telemetry: r.Telemetry()})
			}
		case NodeEvent:
			r.mu.Lock()
			prev, last := r.updateNode(e.Node)
			r.mu.Unlock()
			if e.Node.GetNum() != r.myNode {
				r.heard(e.Node.GetNum(), prev, last)
			}
			if e.Node.GetNum() == r.myNode && e.Node.GetDeviceMetrics() != nil {
				r.setDeviceMetrics(e.Node.GetDeviceMetrics(), e.At)
				r.emitHealth(HealthEvent{Kind: HealthTelemetry, At: e.At, Telemetry: r.Telemetry()})
			}
		case RebootedEvent:
			if !rebooted {
				rebooted = true
				r.mu.Lock()
				r.err = ErrRebooted
				r.mu.Unlock()
				r.emitHealth(HealthEvent{Kind: HealthRebooted, At: e.At, Err: ErrRebooted})
				// The firmware forwards nothing to us until a new handshake,
				// so this session is over: close and let the owner reopen.
				go r.c.Close()
			}
		}
	}

	r.mu.Lock()
	if r.err == nil && !r.closedByUs {
		if err := r.c.Err(); err != nil {
			r.err = fmt.Errorf("%w: %v", ErrRadioClosed, err)
		} else {
			r.err = ErrRadioClosed
		}
	}
	err := r.err
	for id, ch := range r.admin {
		close(ch)
		delete(r.admin, id)
	}
	r.mu.Unlock()
	close(r.done)
	r.emitHealth(HealthEvent{Kind: HealthDisconnected, At: time.Now(), Err: err})
	close(r.health)
	close(r.frames)
}

func (r *Radio) emitHealth(e HealthEvent) {
	select {
	case r.health <- e:
	default:
		if e.Kind == HealthDisconnected || e.Kind == HealthRebooted {
			// Make room: these must not be lost.
			select {
			case <-r.health:
			default:
			}
			select {
			case r.health <- e:
			default:
			}
		}
	}
}

func (r *Radio) onPacket(at time.Time, pkt *pb.MeshPacket) {
	d := pkt.GetDecoded()
	if from := pkt.GetFrom(); from != 0 && from != r.myNode {
		rx := at
		if t := pkt.GetRxTime(); t != 0 {
			rx = time.Unix(int64(t), 0)
		}
		r.mu.Lock()
		n := r.node(from)
		prev := n.LastHeard
		if rx.After(n.LastHeard) {
			n.LastHeard = rx
		}
		last := n.LastHeard
		if hs := pkt.GetHopStart(); hs != 0 && hs >= pkt.GetHopLimit() {
			n.HopsAway = int(hs - pkt.GetHopLimit())
		}
		r.mu.Unlock()
		r.heard(from, prev, last)
	}
	if d == nil {
		return // encrypted with a key the radio doesn't have
	}
	switch d.GetPortnum() {
	case r.cfg.PortNum:
		if pkt.GetFrom() == r.myNode {
			return
		}
		r.deliver(at, pkt)
	case pb.PortNum_ADMIN_APP:
		r.onAdmin(pkt)
	case pb.PortNum_TELEMETRY_APP:
		if pkt.GetFrom() != r.myNode && pkt.GetFrom() != 0 {
			return
		}
		var t pb.Telemetry
		if proto.Unmarshal(d.GetPayload(), &t) != nil {
			return
		}
		switch {
		case t.GetDeviceMetrics() != nil:
			r.setDeviceMetrics(t.GetDeviceMetrics(), at)
		case t.GetLocalStats() != nil:
			ls := t.GetLocalStats()
			r.mu.Lock()
			r.tel.LocalStats = ls
			r.tel.ChannelUtilization, r.tel.AirUtilTx, r.tel.MetricsAt = ls.GetChannelUtilization(), ls.GetAirUtilTx(), at
			r.mu.Unlock()
		default:
			return
		}
		r.emitHealth(HealthEvent{Kind: HealthTelemetry, At: at, Telemetry: r.Telemetry()})
	}
}

func (r *Radio) setDeviceMetrics(m *pb.DeviceMetrics, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m.ChannelUtilization == nil && m.AirUtilTx == nil {
		return
	}
	if m.ChannelUtilization != nil {
		r.tel.ChannelUtilization = m.GetChannelUtilization()
	}
	if m.AirUtilTx != nil {
		r.tel.AirUtilTx = m.GetAirUtilTx()
	}
	r.tel.MetricsAt = at
}

func (r *Radio) deliver(at time.Time, pkt *pb.MeshPacket) {
	f := InboundFrame{
		Frame:        pkt.GetDecoded().GetPayload(),
		From:         pkt.GetFrom(),
		To:           pkt.GetTo(),
		Channel:      pkt.GetChannel(),
		ID:           pkt.GetId(),
		HopStart:     pkt.GetHopStart(),
		HopLimit:     pkt.GetHopLimit(),
		HopsAway:     -1,
		RxSNR:        pkt.GetRxSnr(),
		RxRSSI:       pkt.GetRxRssi(),
		RxTime:       at,
		ViaMQTT:      pkt.GetViaMqtt(),
		PKIEncrypted: pkt.GetPkiEncrypted(),
	}
	if f.HopStart != 0 && f.HopStart >= f.HopLimit {
		f.HopsAway = int(f.HopStart - f.HopLimit)
	}
	if t := pkt.GetRxTime(); t != 0 {
		f.RxTime = time.Unix(int64(t), 0)
	}
	select {
	case r.frames <- f:
	default:
		r.DroppedFrames.Add(1)
	}
}

// node returns the NodeStatus for num, creating it. r.mu must be held.
func (r *Radio) node(num uint32) *NodeStatus {
	n := r.nodes[num]
	if n == nil {
		n = &NodeStatus{Num: num, HopsAway: -1}
		r.nodes[num] = n
	}
	return n
}

// updateNode merges a NodeInfo, and returns the node's LastHeard before
// and after. r.mu must be held (or r not yet shared).
func (r *Radio) updateNode(ni *pb.NodeInfo) (prev, last time.Time) {
	n := r.node(ni.GetNum())
	prev = n.LastHeard
	if u := ni.GetUser(); u != nil {
		n.LongName, n.ShortName = u.GetLongName(), u.GetShortName()
		n.HasPublicKey = len(u.GetPublicKey()) == 32
	}
	if lh := ni.GetLastHeard(); lh != 0 {
		if t := time.Unix(int64(lh), 0); t.After(n.LastHeard) {
			n.LastHeard = t
		}
	}
	if ni.HopsAway != nil {
		n.HopsAway = int(ni.GetHopsAway())
	}
	return prev, n.LastHeard
}

// heard calls OnNodeHeard if node's LastHeard moved forward. r.mu must not
// be held.
func (r *Radio) heard(node uint32, prev, last time.Time) {
	if f := r.cfg.OnNodeHeard; f != nil && last.After(prev) {
		f(node, prev, last)
	}
}

// findChannel returns the enabled channel with the given name, or nil.
func findChannel(s *Snapshot, name string) *pb.Channel {
	var best *pb.Channel
	for _, ch := range s.Channels {
		if ch.GetRole() == pb.Channel_DISABLED || ch.GetSettings().GetName() != name {
			continue
		}
		if best == nil || ch.GetIndex() < best.GetIndex() {
			best = ch
		}
	}
	return best
}
