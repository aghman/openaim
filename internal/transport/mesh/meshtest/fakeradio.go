// Package meshtest provides in-memory fake Meshtastic radios that speak the
// client stream API, for testing code built on internal/transport/mesh.
//
// A FakeRadio on its own models what the client relies on: the want_config
// handshake, QueueStatus after each packet (with a TX queue that can be
// paused to fill up), routing acks/NAKs (including TOO_LARGE), admin
// get/set_channel with a session passkey, telemetry, reboots and dropped
// connections, and injection of received packets. Attach radios to a
// FakeMesh to have them hear each other (see fakemesh.go).
package meshtest

import (
	"bytes"
	"crypto/rand"
	"net"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/aghman/openaim/internal/meshpb"
	"github.com/aghman/openaim/internal/transport/mesh"
)

// QueueFullRes is the QueueStatus.res the fake reports when its TX queue is
// full and it drops the packet (the firmware's ERRNO_UNKNOWN).
const QueueFullRes = 32

// FakeRadio is the radio side of an in-memory client connection.
type FakeRadio struct {
	MyNode uint32
	// Peers are nodes in the fake NodeDB. Without a FakeMesh, packets sent to
	// them with want_ack are acked by them (unless listed in Silent).
	Peers []uint32
	// Silent peers never ack (simulates an unreachable node). Standalone only.
	Silent map[uint32]bool
	// MaxBroadcastPayload / MaxDMPayload: payloads above these get a local
	// TOO_LARGE NAK, mimicking the firmware's encryption size check. DMs are
	// smaller because Meshtastic PKC adds overhead.
	MaxBroadcastPayload int
	MaxDMPayload        int
	// ImplicitAckBroadcasts makes want_ack broadcasts get an implicit ack from
	// our own node, as when a neighbour's rebroadcast is overheard.
	// Standalone only; on a FakeMesh this happens when a neighbour relays.
	ImplicitAckBroadcasts bool
	// Lora, Device, MQTT and Channels populate the config handshake. MQTT is
	// sent only if non-nil. Channels may be changed by admin set_channel
	// after Start; read them back with Channel.
	Lora     *pb.Config_LoRaConfig
	Device   *pb.Config_DeviceConfig
	MQTT     *pb.ModuleConfig_MQTTConfig
	Channels []*pb.Channel
	// LongName, ShortName and Licensed describe our node's owner.
	LongName  string
	ShortName string
	Licensed  bool
	// QueueMaxlen is the TX queue length. Default 16.
	QueueMaxlen int
	// RequirePasskey makes set_channel demand the session passkey from a
	// get response, as firmware 2.5+ does. Default true.
	RequirePasskey bool

	mesh *FakeMesh

	mu        sync.Mutex
	conn      net.Conn
	fw        *mesh.FrameWriter
	rebooted  bool // since the last want_config: forward nothing
	sent      []*pb.MeshPacket
	admins    []*pb.AdminMessage
	passkey   []byte
	queued    int
	txPaused  bool
	txHeld    []*pb.MeshPacket
	heard     map[uint32]*pb.NodeInfo // nodes learned over the (fake) air
	seenFrom  map[[2]uint32]bool      // (from, id) already passed to the client
	rxPackets int
}

// New returns a radio with defaults resembling a stock US LongFast node.
func New() *FakeRadio {
	return &FakeRadio{
		MyNode:                0x0A0B0C0D,
		Peers:                 []uint32{0x11111111},
		Silent:                map[uint32]bool{},
		MaxBroadcastPayload:   233,
		MaxDMPayload:          221,
		ImplicitAckBroadcasts: true,
		Lora: &pb.Config_LoRaConfig{
			UsePreset:   true,
			ModemPreset: pb.Config_LoRaConfig_LONG_FAST,
			Region:      pb.Config_LoRaConfig_US,
			HopLimit:    3,
			TxEnabled:   true,
		},
		Device: &pb.Config_DeviceConfig{},
		Channels: []*pb.Channel{{
			Index:    0,
			Role:     pb.Channel_PRIMARY,
			Settings: &pb.ChannelSettings{Psk: []byte{1}},
		}},
		LongName:       "fake",
		ShortName:      "fk",
		QueueMaxlen:    16,
		RequirePasskey: true,
	}
}

// Start returns the client end of an in-memory connection and begins serving.
// Calling it again (after Drop or Reboot) serves a new connection, like
// reopening a serial port.
func (r *FakeRadio) Start() net.Conn {
	client, radio := net.Pipe()
	r.attachConn(radio)
	go r.serve(radio)
	return client
}

// Serve speaks the radio side of the client API on conn until it closes. A
// FakeRadio serves one connection at a time, like a real radio's serial port.
func (r *FakeRadio) Serve(conn net.Conn) {
	r.attachConn(conn)
	r.serve(conn)
}

func (r *FakeRadio) attachConn(conn net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.conn != nil {
		r.conn.Close()
	}
	r.conn = conn
	r.fw = mesh.NewFrameWriter(conn)
	r.rebooted = false
}

// Sent returns the packets the client has handed to the radio.
func (r *FakeRadio) Sent() []*pb.MeshPacket {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*pb.MeshPacket(nil), r.sent...)
}

// AdminMessages returns the admin messages the client sent to this radio.
func (r *FakeRadio) AdminMessages() []*pb.AdminMessage {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*pb.AdminMessage(nil), r.admins...)
}

// Channel returns a copy of channel slot i (a DISABLED placeholder if unset).
func (r *FakeRadio) Channel(i int32) *pb.Channel {
	r.mu.Lock()
	defer r.mu.Unlock()
	return proto.Clone(r.channelLocked(i)).(*pb.Channel)
}

func (r *FakeRadio) channelLocked(i int32) *pb.Channel {
	for _, ch := range r.Channels {
		if ch.GetIndex() == i {
			return ch
		}
	}
	return &pb.Channel{Index: i, Role: pb.Channel_DISABLED}
}

// SetChannel replaces a channel slot directly (not via admin), e.g. to set
// up radios before Start.
func (r *FakeRadio) SetChannel(ch *pb.Channel) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.setChannelLocked(proto.Clone(ch).(*pb.Channel))
}

func (r *FakeRadio) setChannelLocked(ch *pb.Channel) {
	for i, c := range r.Channels {
		if c.GetIndex() == ch.GetIndex() {
			r.Channels[i] = ch
			return
		}
	}
	r.Channels = append(r.Channels, ch)
}

// Deliver injects a packet as if the radio had received it from the mesh.
func (r *FakeRadio) Deliver(p *pb.MeshPacket) {
	r.send(&pb.FromRadio{PayloadVariant: &pb.FromRadio_Packet{Packet: p}})
}

// WriteDebug writes raw log text onto the stream, as firmware does on serial.
func (r *FakeRadio) WriteDebug(s string) {
	r.mu.Lock()
	c := r.conn
	r.mu.Unlock()
	if c != nil {
		_, _ = c.Write([]byte(s))
	}
}

// SetDeviceMetrics makes the radio report its own channel utilization and
// TX airtime, as the firmware's device telemetry does: a TELEMETRY_APP
// packet from our node.
func (r *FakeRadio) SetDeviceMetrics(channelUtil, airUtilTx float32) {
	payload, err := proto.Marshal(&pb.Telemetry{
		Time: uint32(time.Now().Unix()),
		Variant: &pb.Telemetry_DeviceMetrics{DeviceMetrics: &pb.DeviceMetrics{
			ChannelUtilization: proto.Float32(channelUtil),
			AirUtilTx:          proto.Float32(airUtilTx),
		}},
	})
	if err != nil {
		panic(err)
	}
	r.deliverLocal(pb.PortNum_TELEMETRY_APP, payload)
}

// SendLocalStats makes the radio report LocalStats to the client.
func (r *FakeRadio) SendLocalStats(ls *pb.LocalStats) {
	payload, err := proto.Marshal(&pb.Telemetry{
		Time:    uint32(time.Now().Unix()),
		Variant: &pb.Telemetry_LocalStats{LocalStats: ls},
	})
	if err != nil {
		panic(err)
	}
	r.deliverLocal(pb.PortNum_TELEMETRY_APP, payload)
}

func (r *FakeRadio) deliverLocal(port pb.PortNum, payload []byte) {
	r.Deliver(&pb.MeshPacket{
		From: r.MyNode, To: mesh.BroadcastAddr, Id: randUint32(), RxTime: proto.Uint32(uint32(time.Now().Unix())),
		PayloadVariant: &pb.MeshPacket_Decoded{Decoded: &pb.Data{Portnum: port, Payload: payload}},
	})
}

// UpdateNode pushes a NodeDB update to the client, as the firmware does
// after the handshake.
func (r *FakeRadio) UpdateNode(n *pb.NodeInfo) {
	r.send(&pb.FromRadio{PayloadVariant: &pb.FromRadio_NodeInfo{NodeInfo: n}})
}

// Reboot tells the client the radio rebooted. Like the firmware, the radio
// then forwards nothing on this connection until a new want_config.
func (r *FakeRadio) Reboot() {
	r.send(&pb.FromRadio{PayloadVariant: &pb.FromRadio_Rebooted{Rebooted: true}})
	r.mu.Lock()
	r.rebooted = true
	r.passkey = nil
	r.mu.Unlock()
}

// Drop closes the current connection abruptly (USB unplugged, TCP reset).
func (r *FakeRadio) Drop() {
	r.mu.Lock()
	c := r.conn
	r.mu.Unlock()
	if c != nil {
		c.Close()
	}
}

// PauseTX stops the radio from transmitting: accepted packets stay in its TX
// queue until ResumeTX, and once it is full new packets are refused with
// QueueFullRes.
func (r *FakeRadio) PauseTX() {
	r.mu.Lock()
	r.txPaused = true
	r.mu.Unlock()
}

// ResumeTX transmits the held packets and resumes normal operation. Like the
// firmware, it doesn't tell the client the queue drained.
func (r *FakeRadio) ResumeTX() {
	r.mu.Lock()
	r.txPaused = false
	held := r.txHeld
	r.txHeld = nil
	r.queued -= len(held)
	r.mu.Unlock()
	for _, p := range held {
		r.transmit(p)
	}
}

// QueueLen is how many packets wait in the TX queue.
func (r *FakeRadio) QueueLen() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.queued
}

func (r *FakeRadio) send(m *pb.FromRadio) {
	b, err := proto.Marshal(m)
	if err != nil {
		panic(err)
	}
	r.mu.Lock()
	fw := r.fw
	r.mu.Unlock()
	if fw != nil {
		_ = fw.WriteFrame(b)
	}
}

// forward passes a packet heard over the air to the client, unless the
// radio rebooted since the last handshake.
func (r *FakeRadio) forward(p *pb.MeshPacket) {
	r.mu.Lock()
	skip := r.rebooted
	r.mu.Unlock()
	if !skip {
		r.Deliver(p)
	}
}

func (r *FakeRadio) serve(conn net.Conn) {
	fr := mesh.NewFrameReader(conn)
	for {
		b, err := fr.ReadFrame()
		if err != nil {
			return
		}
		var m pb.ToRadio
		if proto.Unmarshal(b, &m) != nil {
			continue
		}
		switch v := m.PayloadVariant.(type) {
		case *pb.ToRadio_WantConfigId:
			r.mu.Lock()
			r.rebooted = false
			r.mu.Unlock()
			r.sendConfig(v.WantConfigId)
		case *pb.ToRadio_Packet:
			r.onPacket(v.Packet)
		case *pb.ToRadio_Disconnect:
			conn.Close()
			return
		}
	}
}

func (r *FakeRadio) selfInfo() *pb.NodeInfo {
	return &pb.NodeInfo{
		Num: r.MyNode,
		User: &pb.User{
			LongName: r.LongName, ShortName: r.ShortName, IsLicensed: r.Licensed,
			PublicKey: fakeKey(r.MyNode),
		},
		LastHeard: uint32(time.Now().Unix()),
	}
}

func (r *FakeRadio) sendConfig(nonce uint32) {
	r.send(&pb.FromRadio{PayloadVariant: &pb.FromRadio_MyInfo{MyInfo: &pb.MyNodeInfo{MyNodeNum: r.MyNode}}})
	r.send(&pb.FromRadio{PayloadVariant: &pb.FromRadio_Metadata{Metadata: &pb.DeviceMetadata{FirmwareVersion: "2.8.3.fake", HasPKC: true}}})

	r.mu.Lock()
	nodes := []*pb.NodeInfo{r.selfInfo()}
	for _, n := range r.Peers {
		if h, ok := r.heard[n]; ok {
			nodes = append(nodes, h)
			continue
		}
		nodes = append(nodes, &pb.NodeInfo{Num: n, User: &pb.User{LongName: "fake", ShortName: "fk", PublicKey: fakeKey(n)}})
	}
	for n, h := range r.heard {
		if !r.isPeer(n) {
			nodes = append(nodes, h)
		}
	}
	var channels []*pb.Channel
	for _, ch := range r.Channels {
		channels = append(channels, proto.Clone(ch).(*pb.Channel))
	}
	r.mu.Unlock()

	for _, n := range nodes {
		r.send(&pb.FromRadio{PayloadVariant: &pb.FromRadio_NodeInfo{NodeInfo: n}})
	}
	for _, ch := range channels {
		r.send(&pb.FromRadio{PayloadVariant: &pb.FromRadio_Channel{Channel: ch}})
	}
	r.send(&pb.FromRadio{PayloadVariant: &pb.FromRadio_Config{Config: &pb.Config{PayloadVariant: &pb.Config_Lora{Lora: r.Lora}}}})
	dev := r.Device
	if dev == nil {
		dev = &pb.Config_DeviceConfig{}
	}
	r.send(&pb.FromRadio{PayloadVariant: &pb.FromRadio_Config{Config: &pb.Config{PayloadVariant: &pb.Config_Device{Device: dev}}}})
	if r.MQTT != nil {
		r.send(&pb.FromRadio{PayloadVariant: &pb.FromRadio_ModuleConfig{ModuleConfig: &pb.ModuleConfig{PayloadVariant: &pb.ModuleConfig_Mqtt{Mqtt: r.MQTT}}}})
	}
	r.send(&pb.FromRadio{PayloadVariant: &pb.FromRadio_ConfigCompleteId{ConfigCompleteId: nonce}})
}

func (r *FakeRadio) onPacket(p *pb.MeshPacket) {
	r.mu.Lock()
	r.sent = append(r.sent, p)
	r.mu.Unlock()

	if p.GetDecoded().GetPortnum() == pb.PortNum_ADMIN_APP && (p.GetTo() == r.MyNode || p.GetTo() == 0) {
		// Handled locally: the reply reaches the client before the
		// QueueStatus, as in the firmware (sendToMesh handles local
		// delivery, then reports the queue).
		r.onAdmin(p)
		r.queueStatus(0, p.GetId())
		return
	}

	limit := r.MaxBroadcastPayload
	if p.GetTo() != mesh.BroadcastAddr {
		limit = r.MaxDMPayload
	}
	if len(p.GetDecoded().GetPayload()) > limit {
		r.routing(r.MyNode, p.GetId(), pb.Routing_TOO_LARGE)
		return
	}

	r.mu.Lock()
	maxlen := r.queueMaxlen()
	if r.queued >= maxlen {
		r.mu.Unlock()
		r.queueStatus(QueueFullRes, p.GetId())
		return
	}
	r.queued++
	held := r.txPaused
	if held {
		r.txHeld = append(r.txHeld, p)
	}
	r.mu.Unlock()
	r.queueStatus(0, p.GetId())
	if held {
		return
	}
	r.mu.Lock()
	r.queued--
	r.mu.Unlock()
	r.transmit(p)
}

func (r *FakeRadio) queueMaxlen() int {
	if r.QueueMaxlen <= 0 {
		return 16
	}
	return r.QueueMaxlen
}

// queueStatus reports the queue as it stands (after any enqueue).
func (r *FakeRadio) queueStatus(res int32, id uint32) {
	r.mu.Lock()
	maxlen := r.queueMaxlen()
	free := maxlen - r.queued
	r.mu.Unlock()
	r.send(&pb.FromRadio{PayloadVariant: &pb.FromRadio_QueueStatus{QueueStatus: &pb.QueueStatus{
		Res: res, Free: uint32(free), Maxlen: uint32(maxlen), MeshPacketId: id,
	}}})
}

// transmit puts a packet on the air: onto the mesh if attached, else the
// standalone ack model.
func (r *FakeRadio) transmit(p *pb.MeshPacket) {
	if m := r.mesh; m != nil {
		m.transmit(r, p)
		return
	}
	if !p.GetWantAck() {
		return
	}
	switch {
	case p.GetTo() == mesh.BroadcastAddr:
		if r.ImplicitAckBroadcasts {
			r.routing(r.MyNode, p.GetId(), pb.Routing_NONE)
		}
	case r.isPeer(p.GetTo()) && !r.Silent[p.GetTo()]:
		r.routing(p.GetTo(), p.GetId(), pb.Routing_NONE)
	default:
		r.routing(r.MyNode, p.GetId(), pb.Routing_MAX_RETRANSMIT)
	}
}

func (r *FakeRadio) isPeer(n uint32) bool {
	for _, p := range r.Peers {
		if p == n {
			return true
		}
	}
	return false
}

func (r *FakeRadio) routing(from, requestID uint32, reason pb.Routing_Error) {
	r.Deliver(routingPacket(from, r.MyNode, requestID, reason))
}

func routingPacket(from, to, requestID uint32, reason pb.Routing_Error) *pb.MeshPacket {
	payload, err := proto.Marshal(&pb.Routing{Variant: &pb.Routing_ErrorReason{ErrorReason: reason}})
	if err != nil {
		panic(err)
	}
	return &pb.MeshPacket{
		From: from,
		To:   to,
		Id:   randUint32(),
		PayloadVariant: &pb.MeshPacket_Decoded{Decoded: &pb.Data{
			Portnum:   pb.PortNum_ROUTING_APP,
			Payload:   payload,
			RequestId: requestID,
		}},
	}
}

// onAdmin answers get_channel_request and applies set_channel.
func (r *FakeRadio) onAdmin(p *pb.MeshPacket) {
	var m pb.AdminMessage
	if proto.Unmarshal(p.GetDecoded().GetPayload(), &m) != nil {
		r.routing(r.MyNode, p.GetId(), pb.Routing_BAD_REQUEST)
		return
	}
	r.mu.Lock()
	r.admins = append(r.admins, proto.Clone(&m).(*pb.AdminMessage))
	if r.passkey == nil {
		r.passkey = make([]byte, 8)
		_, _ = rand.Read(r.passkey)
	}
	key := append([]byte(nil), r.passkey...)
	r.mu.Unlock()

	switch v := m.PayloadVariant.(type) {
	case *pb.AdminMessage_GetChannelRequest:
		idx := int32(v.GetChannelRequest) - 1
		if idx < 0 || idx >= 8 {
			r.routing(r.MyNode, p.GetId(), pb.Routing_BAD_REQUEST)
			return
		}
		ch := r.Channel(idx)
		r.adminReply(p.GetId(), &pb.AdminMessage{
			SessionPasskey: key,
			PayloadVariant: &pb.AdminMessage_GetChannelResponse{GetChannelResponse: ch},
		})
	case *pb.AdminMessage_SetChannel:
		if r.RequirePasskey && !bytes.Equal(m.GetSessionPasskey(), key) {
			r.routing(r.MyNode, p.GetId(), pb.Routing_ADMIN_BAD_SESSION_KEY)
			return
		}
		ch := v.SetChannel
		if ch.GetIndex() < 0 || ch.GetIndex() >= 8 {
			r.routing(r.MyNode, p.GetId(), pb.Routing_BAD_REQUEST)
			return
		}
		r.SetChannel(ch)
		if p.GetDecoded().GetWantResponse() {
			r.routing(r.MyNode, p.GetId(), pb.Routing_NONE)
		}
	default:
		r.routing(r.MyNode, p.GetId(), pb.Routing_BAD_REQUEST)
	}
}

func (r *FakeRadio) adminReply(requestID uint32, m *pb.AdminMessage) {
	payload, err := proto.Marshal(m)
	if err != nil {
		panic(err)
	}
	r.Deliver(&pb.MeshPacket{
		From: r.MyNode, To: r.MyNode, Id: randUint32(),
		PayloadVariant: &pb.MeshPacket_Decoded{Decoded: &pb.Data{
			Portnum: pb.PortNum_ADMIN_APP, Payload: payload, RequestId: requestID,
		}},
	})
}

// fakeKey is a stand-in 32-byte public key for node n.
func fakeKey(n uint32) []byte {
	k := make([]byte, 32)
	k[0], k[1], k[2], k[3] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n)
	k[31] = 1
	return k
}

func randUint32() uint32 {
	var b [4]byte
	for {
		_, _ = rand.Read(b[:])
		if v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]); v != 0 {
			return v
		}
	}
}
