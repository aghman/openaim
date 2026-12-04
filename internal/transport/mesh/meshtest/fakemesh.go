package meshtest

import (
	"container/heap"
	"math/rand"
	"sort"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/aghman/openaim/internal/meshpb"
	"github.com/aghman/openaim/internal/transport/mesh"
)

// Link is a radio link between two nodes (symmetric).
type Link struct {
	// Loss is the probability a single transmission over the link is lost.
	Loss float64
	// SNR and RSSI are what the receiver reports.
	SNR  float32
	RSSI int32
}

// MeshOptions configures a FakeMesh.
type MeshOptions struct {
	// Seed drives every loss decision, so a run is reproducible as long as
	// the test sends in a fixed order.
	Seed int64
	// HopDelay is the time each hop takes. Default 0 (deliver at once).
	HopDelay time.Duration
	// Retransmissions is how often the sending radio retries a want_ack DM
	// that wasn't acked (the firmware's NUM_RELIABLE_RETX is 3). Default 3;
	// negative means none.
	Retransmissions int
	// AckTimeout is how long the sender waits for an ack before retrying,
	// and after the last try before giving up. Default 20 ms. Keep it above
	// the round trip (2 × hops × HopDelay).
	AckTimeout time.Duration
	// GiveUpReason is the NAK a DM gets when all tries fail. Default
	// MAX_RETRANSMIT.
	GiveUpReason pb.Routing_Error
	// DefaultLink is used between every pair of radios (until Link, Unlink
	// or Chain sets the topology explicitly) and by Chain. Zero means no
	// loss, SNR 6, RSSI -90.
	DefaultLink Link
}

// FakeMesh connects FakeRadios over a simulated LoRa mesh:
//
//   - Topology: every radio hears every other (default), or explicit links
//     (Link, Chain). Each link has its own loss, drawn from a seeded RNG.
//   - Flooding: every radio that hears a packet for the first time relays it
//     with hop_limit-1 while hop_limit > 0, subject to its rebroadcast mode
//     (NONE relays nothing; LOCAL_ONLY/KNOWN_ONLY relay only channels they
//     have; CORE_PORTNUMS_ONLY also drops PortNums ≥ 256). The destination
//     of a DM doesn't relay it. hop_start is the sender's hop limit.
//   - Broadcasts reach the client of every radio that has a channel with the
//     same name and PSK, reported on that radio's channel index.
//   - DMs reach the destination's client (as PKC: decodable whatever its
//     channels); relaying still needs the channel the DM was sent on. With
//     want_ack the destination acks (a ROUTING_APP packet flooded back);
//     the sender retries Retransmissions times, each try an independent
//     flood, then NAKs GiveUpReason to its own client. Duplicates reach a
//     client once; a destination re-acks each copy it hears.
//   - A want_ack broadcast gets an implicit ack when a neighbour relays it.
//   - A radio pushes a NodeInfo to its client the first time it hears a node.
//
// Radios must be added before their Start.
type FakeMesh struct {
	opts MeshOptions

	mu       sync.Mutex
	rng      *rand.Rand
	radios   map[uint32]*FakeRadio
	explicit bool
	links    map[[2]uint32]Link
	lost     int // transmissions lost to a link's Loss

	sched *scheduler
}

// NewMesh returns an empty mesh.
func NewMesh(opts MeshOptions) *FakeMesh {
	if opts.Retransmissions == 0 {
		opts.Retransmissions = 3
	} else if opts.Retransmissions < 0 {
		opts.Retransmissions = 0
	}
	if opts.AckTimeout == 0 {
		opts.AckTimeout = 20 * time.Millisecond
	}
	if opts.GiveUpReason == pb.Routing_NONE {
		opts.GiveUpReason = pb.Routing_MAX_RETRANSMIT
	}
	if opts.DefaultLink == (Link{}) {
		opts.DefaultLink = Link{SNR: 6, RSSI: -90}
	}
	return &FakeMesh{
		opts:   opts,
		rng:    rand.New(rand.NewSource(opts.Seed)),
		radios: make(map[uint32]*FakeRadio),
		links:  make(map[[2]uint32]Link),
		sched:  newScheduler(),
	}
}

// NewRadio adds a radio with New's defaults, node number node and no peers.
func (m *FakeMesh) NewRadio(node uint32) *FakeRadio {
	r := New()
	r.MyNode = node
	r.Peers = nil
	m.Attach(r)
	return r
}

// Attach adds an existing radio to the mesh.
func (m *FakeMesh) Attach(r *FakeRadio) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r.mesh = m
	m.radios[r.MyNode] = r
}

// Radio returns the radio with node number n, or nil.
func (m *FakeMesh) Radio(n uint32) *FakeRadio {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.radios[n]
}

func linkKey(a, b uint32) [2]uint32 {
	if a > b {
		a, b = b, a
	}
	return [2]uint32{a, b}
}

// Link connects a and b with l, switching to explicit topology: from then
// on only linked radios hear each other.
func (m *FakeMesh) Link(a, b uint32, l Link) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.explicit = true
	m.links[linkKey(a, b)] = l
}

// Unlink removes the link between a and b (switching to explicit topology).
func (m *FakeMesh) Unlink(a, b uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.explicit {
		m.materializeLocked()
	}
	m.explicit = true
	delete(m.links, linkKey(a, b))
}

// Chain makes the topology a line nodes[0] – nodes[1] – … with DefaultLink.
func (m *FakeMesh) Chain(nodes ...uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.explicit = true
	m.links = make(map[[2]uint32]Link)
	for i := 1; i < len(nodes); i++ {
		m.links[linkKey(nodes[i-1], nodes[i])] = m.opts.DefaultLink
	}
}

// SetLoss changes the loss on the a–b link (creating it in an explicit
// topology if needed).
func (m *FakeMesh) SetLoss(a, b uint32, loss float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.explicit {
		m.materializeLocked()
		m.explicit = true
	}
	l, ok := m.links[linkKey(a, b)]
	if !ok {
		l = m.opts.DefaultLink
	}
	l.Loss = loss
	m.links[linkKey(a, b)] = l
}

// materializeLocked turns the implicit all-neighbours topology into links.
func (m *FakeMesh) materializeLocked() {
	for a := range m.radios {
		for b := range m.radios {
			if a < b {
				if _, ok := m.links[linkKey(a, b)]; !ok {
					m.links[linkKey(a, b)] = m.opts.DefaultLink
				}
			}
		}
	}
}

// Lost is how many single transmissions over a link (a packet, a relay of
// it, or an ack) were lost to the link's Loss so far.
func (m *FakeMesh) Lost() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lost
}

// Close stops the mesh's scheduler; pending deliveries are dropped.
func (m *FakeMesh) Close() { m.sched.close() }

// neighboursLocked lists a's neighbours in node order, with their links.
func (m *FakeMesh) neighboursLocked(a uint32) ([]uint32, []Link) {
	var ns []uint32
	for n := range m.radios {
		if n == a {
			continue
		}
		if !m.explicit {
			ns = append(ns, n)
			continue
		}
		if _, ok := m.links[linkKey(a, n)]; ok {
			ns = append(ns, n)
		}
	}
	sort.Slice(ns, func(i, j int) bool { return ns[i] < ns[j] })
	ls := make([]Link, len(ns))
	for i, n := range ns {
		if m.explicit {
			ls[i] = m.links[linkKey(a, n)]
		} else {
			ls[i] = m.opts.DefaultLink
		}
	}
	return ns, ls
}

// reception is one radio hearing one flood.
type reception struct {
	to       *FakeRadio
	depth    int    // hops from the sender: 1 = direct neighbour
	hopLimit uint32 // as received
	link     Link
}

// floodLocked works out who hears a packet sent by src with hopLimit.
// m.mu must be held (it draws from the RNG).
func (m *FakeMesh) floodLocked(src *FakeRadio, pkt *pb.MeshPacket, key chanKey, hopLimit uint32) (rx []reception, neighbourRelayed bool) {
	type tx struct {
		node uint32
		hl   uint32
	}
	heard := map[uint32]bool{src.MyNode: true}
	frontier := []tx{{src.MyNode, hopLimit}}
	for depth := 1; len(frontier) > 0; depth++ {
		var next []tx
		for _, t := range frontier {
			ns, ls := m.neighboursLocked(t.node)
			for i, n := range ns {
				if heard[n] {
					continue
				}
				if ls[i].Loss > 0 && m.rng.Float64() < ls[i].Loss {
					m.lost++
					continue
				}
				heard[n] = true
				r := m.radios[n]
				rx = append(rx, reception{to: r, depth: depth, hopLimit: t.hl, link: ls[i]})
				if t.hl > 0 && n != pkt.GetTo() && r.relays(pkt, key) {
					next = append(next, tx{n, t.hl - 1})
					if depth == 1 {
						neighbourRelayed = true
					}
				}
			}
		}
		frontier = next
	}
	return rx, neighbourRelayed
}

// chanKey identifies a channel across radios: name and PSK.
type chanKey struct {
	name string
	psk  string
}

func keyOf(ch *pb.Channel) chanKey {
	return chanKey{ch.GetSettings().GetName(), string(ch.GetSettings().GetPsk())}
}

// channelFor returns this radio's index for a channel key, if it has one.
func (r *FakeRadio) channelFor(k chanKey) (uint32, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ch := range r.Channels {
		if ch.GetRole() != pb.Channel_DISABLED && keyOf(ch) == k {
			return uint32(ch.GetIndex()), true
		}
	}
	return 0, false
}

// relays applies the radio's rebroadcast mode to a packet it heard.
func (r *FakeRadio) relays(pkt *pb.MeshPacket, k chanKey) bool {
	mode := r.Device.GetRebroadcastMode()
	_, known := r.channelFor(k)
	switch mode {
	case pb.Config_DeviceConfig_NONE:
		return false
	case pb.Config_DeviceConfig_LOCAL_ONLY, pb.Config_DeviceConfig_KNOWN_ONLY:
		return known
	case pb.Config_DeviceConfig_CORE_PORTNUMS_ONLY:
		return known && pkt.GetDecoded().GetPortnum() < pb.PortNum_PRIVATE_APP
	default:
		return true
	}
}

// transmit puts a packet from src on the air. It runs on src's serve
// goroutine, after the QueueStatus: the loss draws for every try happen
// here, in order, so they are reproducible; deliveries are scheduled.
func (m *FakeMesh) transmit(src *FakeRadio, p *pb.MeshPacket) {
	pkt := proto.Clone(p).(*pb.MeshPacket)
	pkt.From = src.MyNode
	if pkt.HopLimit == 0 {
		pkt.HopLimit = src.Lora.GetHopLimit()
	}
	pkt.HopStart = pkt.HopLimit
	src.mu.Lock()
	key := keyOf(src.channelLocked(int32(pkt.GetChannel())))
	src.mu.Unlock()

	isDM := pkt.GetTo() != mesh.BroadcastAddr
	tries := 1
	if isDM && pkt.GetWantAck() {
		tries += m.opts.Retransmissions
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	acked := false
	for try := 0; try < tries && !acked; try++ {
		base := now.Add(time.Duration(try) * m.opts.AckTimeout)
		rx, relayed := m.floodLocked(src, pkt, key, pkt.HopLimit)
		if !isDM && pkt.GetWantAck() && relayed {
			at := base.Add(2 * m.opts.HopDelay)
			id := pkt.GetId()
			m.sched.at(at, func() { src.forward(routingPacket(src.MyNode, src.MyNode, id, pb.Routing_NONE)) })
		}
		for _, x := range rx {
			at := base.Add(time.Duration(x.depth) * m.opts.HopDelay)
			m.scheduleReceive(at, x, pkt, key)
			if isDM && x.to.MyNode == pkt.GetTo() && pkt.GetWantAck() {
				if m.ackLocked(at, x.to, src, pkt) {
					acked = true
				}
			}
		}
	}
	if isDM && pkt.GetWantAck() && !acked {
		at := now.Add(time.Duration(tries) * m.opts.AckTimeout)
		id, reason := pkt.GetId(), m.opts.GiveUpReason
		m.sched.at(at, func() { src.forward(routingPacket(src.MyNode, src.MyNode, id, reason)) })
	}
}

// ackLocked floods dst's ack for pkt back towards src, reporting whether it
// gets there. The ack is sent on the same channel, as the firmware does.
func (m *FakeMesh) ackLocked(at time.Time, dst, src *FakeRadio, pkt *pb.MeshPacket) bool {
	ack := routingPacket(dst.MyNode, src.MyNode, pkt.GetId(), pb.Routing_NONE)
	ack.Channel = pkt.GetChannel()
	ack.HopLimit = dst.Lora.GetHopLimit()
	ack.HopStart = ack.HopLimit
	src.mu.Lock()
	key := keyOf(src.channelLocked(int32(pkt.GetChannel())))
	src.mu.Unlock()
	rx, _ := m.floodLocked(dst, ack, key, ack.HopLimit)
	for _, x := range rx {
		if x.to == src {
			when := at.Add(time.Duration(x.depth) * m.opts.HopDelay)
			got := proto.Clone(ack).(*pb.MeshPacket)
			got.HopLimit = x.hopLimit
			got.RxSnr, got.RxRssi = x.link.SNR, proto.Int32(x.link.RSSI)
			m.sched.at(when, func() { src.forward(got) })
			return true
		}
	}
	return false
}

// scheduleReceive delivers a heard packet to the receiving radio's client
// if it is for it (a DM to it, or a broadcast on a channel it has).
func (m *FakeMesh) scheduleReceive(at time.Time, x reception, pkt *pb.MeshPacket, key chanKey) {
	r := x.to
	idx, hasChannel := r.channelFor(key)
	switch {
	case pkt.GetTo() == r.MyNode:
		// A DM to this radio: decodable (PKC).
	case pkt.GetTo() == mesh.BroadcastAddr && hasChannel:
	default:
		return
	}
	got := proto.Clone(pkt).(*pb.MeshPacket)
	got.Channel = idx
	got.HopLimit = x.hopLimit
	got.RxSnr = x.link.SNR
	got.RxRssi = proto.Int32(x.link.RSSI)
	got.PkiEncrypted = pkt.GetTo() != mesh.BroadcastAddr
	src := m.radios[pkt.GetFrom()]
	m.sched.at(at, func() {
		got.RxTime = proto.Uint32(uint32(time.Now().Unix()))
		if !r.firstCopy(got.GetFrom(), got.GetId()) {
			return
		}
		r.learn(src, got)
		r.forward(got)
	})
}

// firstCopy records (from, id) and reports whether it is new.
func (r *FakeRadio) firstCopy(from, id uint32) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seenFrom == nil {
		r.seenFrom = make(map[[2]uint32]bool)
	}
	k := [2]uint32{from, id}
	if r.seenFrom[k] {
		return false
	}
	r.seenFrom[k] = true
	return true
}

// learn updates the radio's NodeDB from a packet it heard and, the first
// time it hears the sender, pushes the node to the client.
func (r *FakeRadio) learn(src *FakeRadio, pkt *pb.MeshPacket) {
	if src == nil {
		return
	}
	hops := pkt.GetHopStart() - pkt.GetHopLimit()
	ni := &pb.NodeInfo{
		Num: src.MyNode,
		User: &pb.User{
			LongName: src.LongName, ShortName: src.ShortName, IsLicensed: src.Licensed,
			PublicKey: fakeKey(src.MyNode),
		},
		LastHeard: pkt.GetRxTime(),
		Snr:       pkt.GetRxSnr(),
		HopsAway:  proto.Uint32(hops),
	}
	r.mu.Lock()
	if r.heard == nil {
		r.heard = make(map[uint32]*pb.NodeInfo)
	}
	_, known := r.heard[src.MyNode]
	r.heard[src.MyNode] = ni
	skip := r.rebooted
	r.mu.Unlock()
	if !known && !skip {
		r.UpdateNode(ni)
	}
}

// scheduler runs functions at given times, in time order and, for equal
// times, in the order they were scheduled.
type scheduler struct {
	mu     sync.Mutex
	q      eventHeap
	seq    uint64
	wake   chan struct{}
	closed chan struct{}
	once   sync.Once
}

type event struct {
	at  time.Time
	seq uint64
	fn  func()
}

type eventHeap []event

func (h eventHeap) Len() int { return len(h) }
func (h eventHeap) Less(i, j int) bool {
	if !h[i].at.Equal(h[j].at) {
		return h[i].at.Before(h[j].at)
	}
	return h[i].seq < h[j].seq
}
func (h eventHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *eventHeap) Push(x any)   { *h = append(*h, x.(event)) }
func (h *eventHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	*h = old[:len(old)-1]
	return e
}

func newScheduler() *scheduler {
	s := &scheduler{wake: make(chan struct{}, 1), closed: make(chan struct{})}
	go s.run()
	return s
}

func (s *scheduler) at(t time.Time, fn func()) {
	s.mu.Lock()
	s.seq++
	heap.Push(&s.q, event{at: t, seq: s.seq, fn: fn})
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *scheduler) close() { s.once.Do(func() { close(s.closed) }) }

func (s *scheduler) run() {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		s.mu.Lock()
		var wait time.Duration = time.Hour
		var due *event
		if len(s.q) > 0 {
			if d := time.Until(s.q[0].at); d <= 0 {
				e := heap.Pop(&s.q).(event)
				due = &e
			} else {
				wait = d
			}
		}
		s.mu.Unlock()
		if due != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			due.fn()
			continue
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(wait)
		select {
		case <-s.closed:
			return
		case <-s.wake:
		case <-timer.C:
		}
	}
}
