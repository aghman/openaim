package mesh_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/aghman/openaim/internal/meshpb"
	"github.com/aghman/openaim/internal/transport/mesh"
	"github.com/aghman/openaim/internal/transport/mesh/meshtest"
)

const waitFor = 5 * time.Second

var testPSK = bytes.Repeat([]byte{0x42}, 32)

func openAIMChannel(idx int32, psk []byte) *pb.Channel {
	return &pb.Channel{Index: idx, Role: pb.Channel_SECONDARY, Settings: &pb.ChannelSettings{Name: "OpenAIM", Psk: psk}}
}

func ctxT(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), waitFor)
	t.Cleanup(cancel)
	return ctx
}

func startRadio(t *testing.T, fr *meshtest.FakeRadio, cfg mesh.RadioConfig) *mesh.Radio {
	t.Helper()
	r, err := mesh.StartRadio(ctxT(t), fr.Start(), cfg)
	if err != nil {
		t.Fatalf("StartRadio: %v", err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func recvFrame(t *testing.T, r *mesh.Radio) mesh.InboundFrame {
	t.Helper()
	select {
	case f, ok := <-r.Frames():
		if !ok {
			t.Fatal("Frames closed")
		}
		return f
	case <-time.After(waitFor):
		t.Fatalf("no frame on radio %08x", r.MyNodeNum())
	}
	return mesh.InboundFrame{}
}

// expectNext checks that the next frame r receives is want: proof that
// nothing sent before want reached r.
func expectNext(t *testing.T, r *mesh.Radio, want string) mesh.InboundFrame {
	t.Helper()
	f := recvFrame(t, r)
	if string(f.Frame) != want {
		t.Fatalf("radio %08x got frame %q, want %q", r.MyNodeNum(), f.Frame, want)
	}
	return f
}

// newMeshRadios builds a mesh of radios with the OpenAIM channel at slot 1.
func newMeshRadios(t *testing.T, opts meshtest.MeshOptions, nodes ...uint32) (*meshtest.FakeMesh, []*meshtest.FakeRadio) {
	t.Helper()
	m := meshtest.NewMesh(opts)
	t.Cleanup(m.Close)
	var frs []*meshtest.FakeRadio
	for _, n := range nodes {
		fr := m.NewRadio(n)
		fr.SetChannel(openAIMChannel(1, testPSK))
		frs = append(frs, fr)
	}
	return m, frs
}

func startAll(t *testing.T, frs []*meshtest.FakeRadio, cfg mesh.RadioConfig) []*mesh.Radio {
	t.Helper()
	var rs []*mesh.Radio
	for _, fr := range frs {
		rs = append(rs, startRadio(t, fr, cfg))
	}
	return rs
}

func TestRadioDMAck(t *testing.T) {
	_, frs := newMeshRadios(t, meshtest.MeshOptions{Seed: 1}, 0xA, 0xB)
	rs := startAll(t, frs, mesh.RadioConfig{})
	a, b := rs[0], rs[1]

	res, err := a.SendDM(ctxT(t), 0xB, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != mesh.DMDelivered || res.AckFrom != 0xB || res.DoneAt.IsZero() || res.QueuedAt.IsZero() {
		t.Errorf("result %+v", res)
	}
	f := expectNext(t, b, "hello")
	if f.From != 0xA || f.To != 0xB || f.Broadcast() || !f.PKIEncrypted {
		t.Errorf("frame %+v", f)
	}
	sent := frs[0].Sent()
	p := sent[len(sent)-1]
	if !p.GetWantAck() || p.GetChannel() != 1 || p.GetDecoded().GetPortnum() != pb.PortNum_PRIVATE_APP {
		t.Errorf("sent packet %v", p)
	}
}

// A DM without want_ack reaches the node, and asks its firmware for no
// ack.
func TestRadioDMNoAck(t *testing.T) {
	_, frs := newMeshRadios(t, meshtest.MeshOptions{Seed: 1}, 0xA, 0xB)
	rs := startAll(t, frs, mesh.RadioConfig{})
	a, b := rs[0], rs[1]
	if err := a.SendDMNoAck(ctxT(t), 0xB, []byte("psst")); err != nil {
		t.Fatal(err)
	}
	f := expectNext(t, b, "psst")
	if f.From != 0xA || f.To != 0xB || f.Broadcast() {
		t.Errorf("frame %+v", f)
	}
	sent := frs[0].Sent()
	if p := sent[len(sent)-1]; p.GetWantAck() || p.GetTo() != 0xB || p.GetChannel() != 1 {
		t.Errorf("sent packet %v", p)
	}
	for _, node := range []uint32{0, 0xA, mesh.BroadcastAddr} {
		if err := a.SendDMNoAck(ctxT(t), node, []byte("x")); !errors.Is(err, mesh.ErrBadDestination) {
			t.Errorf("to %08x: %v", node, err)
		}
	}
}

func TestRadioDMOnPrimary(t *testing.T) {
	_, frs := newMeshRadios(t, meshtest.MeshOptions{Seed: 1}, 0xA, 0xB)
	a := startRadio(t, frs[0], mesh.RadioConfig{DMOnPrimary: true})
	startRadio(t, frs[1], mesh.RadioConfig{})
	if res, err := a.SendDM(ctxT(t), 0xB, []byte("x")); err != nil || res.Status != mesh.DMDelivered {
		t.Fatalf("%+v %v", res, err)
	}
	sent := frs[0].Sent()
	if ch := sent[len(sent)-1].GetChannel(); ch != 0 {
		t.Errorf("DM on channel %d, want 0", ch)
	}
}

func TestRadioDMFailures(t *testing.T) {
	t.Run("unreachable gets MAX_RETRANSMIT", func(t *testing.T) {
		_, frs := newMeshRadios(t, meshtest.MeshOptions{Seed: 1}, 0xA, 0xB)
		a := startAll(t, frs, mesh.RadioConfig{})[0]
		res, err := a.SendDM(ctxT(t), 0xDEAD, []byte("x"))
		if err != nil || res.Status != mesh.DMFailed || res.Reason != pb.Routing_MAX_RETRANSMIT || res.AckFrom != 0xA {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("NO_RESPONSE", func(t *testing.T) {
		m, frs := newMeshRadios(t, meshtest.MeshOptions{Seed: 1, GiveUpReason: pb.Routing_NO_RESPONSE}, 0xA, 0xB)
		m.SetLoss(0xA, 0xB, 1)
		a := startAll(t, frs, mesh.RadioConfig{})[0]
		res, err := a.SendDM(ctxT(t), 0xB, []byte("x"))
		if err != nil || res.Status != mesh.DMFailed || res.Reason != pb.Routing_NO_RESPONSE {
			t.Fatalf("%+v %v", res, err)
		}
		if n := m.Lost(); n != 4 { // the send and the firmware's 3 retransmissions
			t.Fatalf("lost %d transmissions", n)
		}
	})
	t.Run("TOO_LARGE", func(t *testing.T) {
		fr := meshtest.New()
		r := startRadio(t, fr, mesh.RadioConfig{MaxFrame: 300})
		res, err := r.SendDM(ctxT(t), fr.Peers[0], make([]byte, 222))
		if err != nil || res.Status != mesh.DMFailed || res.Reason != pb.Routing_TOO_LARGE {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		fr := meshtest.New()
		fr.PauseTX() // queued, never sent, so never answered
		r := startRadio(t, fr, mesh.RadioConfig{DMTimeout: 50 * time.Millisecond})
		res, err := r.SendDM(ctxT(t), fr.Peers[0], []byte("x"))
		if err != nil || res.Status != mesh.DMTimedOut || res.QueuedAt.IsZero() || res.Relayed {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("relayed then delivered", func(t *testing.T) {
		fr := meshtest.New()
		fr.PauseTX()
		r := startRadio(t, fr, mesh.RadioConfig{})
		go func() {
			for len(fr.Sent()) == 0 {
				time.Sleep(time.Millisecond)
			}
			id := fr.Sent()[0].GetId()
			fr.Deliver(routing(fr.MyNode, fr.MyNode, id, pb.Routing_NONE)) // implicit ack
			fr.Deliver(routing(fr.Peers[0], fr.MyNode, id, pb.Routing_NONE))
		}()
		res, err := r.SendDM(ctxT(t), fr.Peers[0], []byte("x"))
		if err != nil || res.Status != mesh.DMDelivered || !res.Relayed || res.AckFrom != fr.Peers[0] {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("bad destination", func(t *testing.T) {
		fr := meshtest.New()
		r := startRadio(t, fr, mesh.RadioConfig{})
		for _, n := range []uint32{0, mesh.BroadcastAddr, fr.MyNode} {
			if _, err := r.SendDM(ctxT(t), n, []byte("x")); !errors.Is(err, mesh.ErrBadDestination) {
				t.Errorf("DM to %08x: %v", n, err)
			}
		}
	})
}

func routing(from, to, requestID uint32, reason pb.Routing_Error) *pb.MeshPacket {
	payload, _ := proto.Marshal(&pb.Routing{Variant: &pb.Routing_ErrorReason{ErrorReason: reason}})
	return &pb.MeshPacket{From: from, To: to, PayloadVariant: &pb.MeshPacket_Decoded{Decoded: &pb.Data{
		Portnum: pb.PortNum_ROUTING_APP, Payload: payload, RequestId: requestID,
	}}}
}

func TestRadioBroadcastToSeveral(t *testing.T) {
	m, frs := newMeshRadios(t, meshtest.MeshOptions{Seed: 1}, 0xA, 0xB, 0xC)
	// C has the channel in slot 3; D has an "OpenAIM" channel with another
	// PSK, so it can't read A's broadcasts.
	frs[2].SetChannel(&pb.Channel{Index: 1, Role: pb.Channel_DISABLED})
	frs[2].SetChannel(openAIMChannel(3, testPSK))
	d := m.NewRadio(0xD)
	d.SetChannel(openAIMChannel(1, bytes.Repeat([]byte{7}, 32)))
	frs = append(frs, d)
	rs := startAll(t, frs, mesh.RadioConfig{})

	if err := rs[0].Broadcast(ctxT(t), []byte("beacon")); err != nil {
		t.Fatal(err)
	}
	for i, wantCh := range map[int]uint32{1: 1, 2: 3} {
		f := expectNext(t, rs[i], "beacon")
		if !f.Broadcast() || f.From != 0xA || f.Channel != wantCh || f.PKIEncrypted {
			t.Errorf("radio %d: frame %+v", i, f)
		}
	}
	sent := frs[0].Sent()
	if p := sent[len(sent)-1]; p.GetWantAck() || p.GetTo() != mesh.BroadcastAddr || p.GetChannel() != 1 {
		t.Errorf("sent %v", p)
	}
	// D heard nothing before this DM.
	if res, err := rs[0].SendDM(ctxT(t), 0xD, []byte("marker")); err != nil || res.Status != mesh.DMDelivered {
		t.Fatalf("%+v %v", res, err)
	}
	expectNext(t, rs[3], "marker")
}

func TestRadioBroadcastNeedsChannel(t *testing.T) {
	r := startRadio(t, meshtest.New(), mesh.RadioConfig{})
	if err := r.Broadcast(ctxT(t), []byte("x")); !errors.Is(err, mesh.ErrNoChannel) {
		t.Fatalf("got %v", err)
	}
}

func TestRadioOversize(t *testing.T) {
	fr := meshtest.New()
	fr.SetChannel(openAIMChannel(1, testPSK))
	r := startRadio(t, fr, mesh.RadioConfig{})
	if r.MaxFrame() != mesh.CanonicalFrameSize {
		t.Errorf("MaxFrame = %d", r.MaxFrame())
	}
	big := make([]byte, mesh.CanonicalFrameSize+1)
	if _, err := r.SendDM(ctxT(t), fr.Peers[0], big); !errors.Is(err, mesh.ErrFrameOversize) {
		t.Errorf("SendDM: %v", err)
	}
	if err := r.Broadcast(ctxT(t), big); !errors.Is(err, mesh.ErrFrameOversize) {
		t.Errorf("Broadcast: %v", err)
	}
	if n := len(fr.Sent()); n != 0 {
		t.Errorf("radio got %d packets", n)
	}
	if err := r.Broadcast(ctxT(t), big[:mesh.CanonicalFrameSize]); err != nil {
		t.Errorf("200 B broadcast: %v", err)
	}

	// A larger MaxFrame lets the radio's own TOO_LARGE through.
	fr2 := meshtest.New()
	fr2.SetChannel(openAIMChannel(1, testPSK))
	r2 := startRadio(t, fr2, mesh.RadioConfig{MaxFrame: 300})
	var nak *mesh.NakError
	if err := r2.Broadcast(ctxT(t), make([]byte, 234)); !errors.As(err, &nak) || nak.Reason != pb.Routing_TOO_LARGE {
		t.Errorf("234 B broadcast: %v", err)
	}
}

func TestRadioInboundFiltersPortNum(t *testing.T) {
	for _, port := range []pb.PortNum{0, 300} {
		t.Run(fmt.Sprint(port), func(t *testing.T) {
			fr := meshtest.New()
			r := startRadio(t, fr, mesh.RadioConfig{PortNum: port})
			ours := r.PortNum()
			pkt := func(port pb.PortNum, payload string) *pb.MeshPacket {
				return &pb.MeshPacket{From: 0x11111111, To: fr.MyNode, Id: 7, HopStart: 3, HopLimit: 2, RxSnr: 4.5, RxRssi: proto.Int32(-101), RxTime: proto.Uint32(1700000000),
					PayloadVariant: &pb.MeshPacket_Decoded{Decoded: &pb.Data{Portnum: port, Payload: []byte(payload)}}}
			}
			fr.Deliver(pkt(pb.PortNum_TEXT_MESSAGE_APP, "text"))
			fr.Deliver(pkt(ours+1, "other private app"))
			fr.Deliver(&pb.MeshPacket{From: 0x11111111, To: mesh.BroadcastAddr, PayloadVariant: &pb.MeshPacket_Encrypted{Encrypted: []byte("??")}})
			own := pkt(ours, "loopback")
			own.From = fr.MyNode
			fr.Deliver(own)
			fr.Deliver(pkt(ours, "frame"))
			f := expectNext(t, r, "frame")
			want := mesh.InboundFrame{
				Frame: []byte("frame"), From: 0x11111111, To: fr.MyNode, ID: 7, HopStart: 3, HopLimit: 2, HopsAway: 1,
				RxSNR: 4.5, RxRSSI: -101, RxTime: time.Unix(1700000000, 0),
			}
			if fmt.Sprint(f) != fmt.Sprint(want) {
				t.Errorf("got  %+v\nwant %+v", f, want)
			}
		})
	}
	if _, err := mesh.NewRadio(nil, mesh.RadioConfig{PortNum: pb.PortNum_TEXT_MESSAGE_APP}); err == nil {
		t.Error("public PortNum accepted")
	}
}

func TestRadioHops(t *testing.T) {
	m, frs := newMeshRadios(t, meshtest.MeshOptions{Seed: 1, HopDelay: time.Millisecond}, 1, 2, 3, 4, 5)
	m.Chain(1, 2, 3, 4, 5)
	frs[0].Lora.HopLimit = 3
	rs := startAll(t, frs, mesh.RadioConfig{})

	if err := rs[0].Broadcast(ctxT(t), []byte("far")); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 4; i++ {
		f := expectNext(t, rs[i], "far")
		if f.HopStart != 3 || f.HopLimit != uint32(3-(i-1)) || f.HopsAway != i-1 {
			t.Errorf("radio %d: hop_start %d hop_limit %d hops away %d", i+1, f.HopStart, f.HopLimit, f.HopsAway)
		}
	}

	// Hop limit 1: node 3 hears it with 0 left, node 4 not at all.
	short := startRadio(t, frs[0], mesh.RadioConfig{HopLimit: 1}) // reconnects radio 1
	if err := short.Broadcast(ctxT(t), []byte("near")); err != nil {
		t.Fatal(err)
	}
	expectNext(t, rs[1], "near")
	if f := expectNext(t, rs[2], "near"); f.HopLimit != 0 || f.HopsAway != 1 {
		t.Errorf("node 3: %+v", f)
	}
	if err := rs[2].Broadcast(ctxT(t), []byte("marker")); err != nil {
		t.Fatal(err)
	}
	expectNext(t, rs[3], "marker")
}

func TestRadioRelayFiltering(t *testing.T) {
	for _, tc := range []struct {
		mode    pb.Config_DeviceConfig_RebroadcastMode
		relayed bool
	}{
		{pb.Config_DeviceConfig_ALL, true},
		{pb.Config_DeviceConfig_LOCAL_ONLY, true},
		{pb.Config_DeviceConfig_CORE_PORTNUMS_ONLY, false},
		{pb.Config_DeviceConfig_NONE, false},
	} {
		t.Run(tc.mode.String(), func(t *testing.T) {
			m, frs := newMeshRadios(t, meshtest.MeshOptions{Seed: 1}, 1, 2, 3)
			m.Chain(1, 2, 3)
			frs[1].Device = &pb.Config_DeviceConfig{RebroadcastMode: tc.mode}
			rs := startAll(t, frs, mesh.RadioConfig{})

			res, err := rs[0].SendDM(ctxT(t), 3, []byte("via relay"))
			if err != nil {
				t.Fatal(err)
			}
			if got := res.Status == mesh.DMDelivered; got != tc.relayed {
				t.Errorf("DM delivered = %v (%+v)", got, res)
			}
			if err := rs[0].Broadcast(ctxT(t), []byte("bcast")); err != nil {
				t.Fatal(err)
			}
			expectNext(t, rs[1], "bcast")
			if err := rs[1].Broadcast(ctxT(t), []byte("marker")); err != nil {
				t.Fatal(err)
			}
			if tc.relayed {
				expectNext(t, rs[2], "via relay")
				expectNext(t, rs[2], "bcast")
			}
			expectNext(t, rs[2], "marker")
		})
	}
}

func TestRadioEnsureChannelCreates(t *testing.T) {
	fr := meshtest.New()
	fr.SetChannel(&pb.Channel{Index: 1, Role: pb.Channel_SECONDARY, Settings: &pb.ChannelSettings{Name: "friends", Psk: []byte{9}}})
	r := startRadio(t, fr, mesh.RadioConfig{})

	if _, err := r.EnsureChannel(ctxT(t), mesh.ChannelOptions{}); !errors.Is(err, mesh.ErrNoChannel) {
		t.Fatalf("without Create: %v", err)
	}
	st, err := r.EnsureChannel(ctxT(t), mesh.ChannelOptions{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	if !st.Created || st.Index != 2 || st.Name != "OpenAIM" || st.UplinkEnabled || st.DownlinkEnabled {
		t.Errorf("status %+v", st)
	}
	ch := fr.Channel(2)
	s := ch.GetSettings()
	if ch.GetRole() != pb.Channel_SECONDARY || s.GetName() != "OpenAIM" || len(s.GetPsk()) != 32 || s.GetUplinkEnabled() || s.GetDownlinkEnabled() {
		t.Errorf("radio channel %v", ch)
	}
	if fr.Channel(1).GetSettings().GetName() != "friends" {
		t.Error("slot 1 overwritten")
	}
	var sets int
	for _, m := range fr.AdminMessages() {
		if m.GetSetChannel() != nil {
			sets++
			if len(m.GetSessionPasskey()) == 0 {
				t.Error("set_channel without session passkey")
			}
		}
	}
	if sets != 1 {
		t.Errorf("%d set_channel messages", sets)
	}
	if idx, ok := r.ChannelIndex(); !ok || idx != 2 {
		t.Errorf("ChannelIndex = %d, %v", idx, ok)
	}
	if snap := r.Client().Snapshot(); snap.Channels[2].GetSettings().GetName() != "OpenAIM" {
		t.Error("snapshot not updated")
	}
	if err := r.Broadcast(ctxT(t), []byte("x")); err != nil {
		t.Fatal(err)
	}
	sent := fr.Sent()
	if c := sent[len(sent)-1].GetChannel(); c != 2 {
		t.Errorf("broadcast on channel %d", c)
	}

	// A second call finds it and changes nothing.
	n := len(fr.AdminMessages())
	if st, err := r.EnsureChannel(ctxT(t), mesh.ChannelOptions{Create: true}); err != nil || st.Created || st.Index != 2 {
		t.Errorf("again: %+v %v", st, err)
	}
	if len(fr.AdminMessages()) != n {
		t.Error("second EnsureChannel sent admin messages")
	}
}

func TestRadioEnsureChannelNoFreeSlot(t *testing.T) {
	fr := meshtest.New()
	for i := int32(1); i < 8; i++ {
		fr.SetChannel(&pb.Channel{Index: i, Role: pb.Channel_SECONDARY, Settings: &pb.ChannelSettings{Name: fmt.Sprint("ch", i)}})
	}
	r := startRadio(t, fr, mesh.RadioConfig{})
	if _, err := r.EnsureChannel(ctxT(t), mesh.ChannelOptions{Create: true}); !errors.Is(err, mesh.ErrNoFreeChannelSlot) {
		t.Fatalf("got %v", err)
	}
	if _, err := r.EnsureChannel(ctxT(t), mesh.ChannelOptions{Create: true, PSK: []byte{1, 2}}); err == nil {
		t.Error("2-byte PSK accepted")
	}
}

// Two radios that create the channel with the same PSK hear each other.
func TestRadioCreatedChannelCarriesBroadcasts(t *testing.T) {
	m := meshtest.NewMesh(meshtest.MeshOptions{Seed: 1})
	t.Cleanup(m.Close)
	a, b := startRadio(t, m.NewRadio(0xA), mesh.RadioConfig{}), startRadio(t, m.NewRadio(0xB), mesh.RadioConfig{})
	for _, r := range []*mesh.Radio{a, b} {
		if _, err := r.EnsureChannel(ctxT(t), mesh.ChannelOptions{Create: true, PSK: testPSK}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Broadcast(ctxT(t), []byte("hi all")); err != nil {
		t.Fatal(err)
	}
	expectNext(t, b, "hi all")
}

func TestRadioExistingMQTTChannel(t *testing.T) {
	fr := meshtest.New()
	ch := openAIMChannel(1, testPSK)
	ch.Settings.UplinkEnabled = true
	ch.Settings.DownlinkEnabled = true
	fr.SetChannel(ch)
	fr.MQTT = &pb.ModuleConfig_MQTTConfig{Enabled: true}
	r := startRadio(t, fr, mesh.RadioConfig{})

	st, err := r.EnsureChannel(ctxT(t), mesh.ChannelOptions{Create: true})
	if err != nil || st.Created || !st.UplinkEnabled || !st.DownlinkEnabled {
		t.Fatalf("%+v %v", st, err)
	}
	if n := len(fr.AdminMessages()); n != 0 {
		t.Errorf("EnsureChannel sent %d admin messages to an existing channel", n)
	}
	codes := warningCodes(r.Warnings())
	for _, c := range []mesh.WarningCode{mesh.WarnChannelUplink, mesh.WarnChannelDownlink, mesh.WarnMQTTPublishing} {
		if !codes[c] {
			t.Errorf("missing warning %s: %v", c, r.Warnings())
		}
	}

	st, err = r.FixChannelMQTT(ctxT(t))
	if err != nil || st.UplinkEnabled || st.DownlinkEnabled {
		t.Fatalf("fix: %+v %v", st, err)
	}
	got := fr.Channel(1)
	if got.GetSettings().GetUplinkEnabled() || got.GetSettings().GetDownlinkEnabled() || !bytes.Equal(got.GetSettings().GetPsk(), testPSK) || got.GetSettings().GetName() != "OpenAIM" {
		t.Errorf("after fix: %v", got)
	}
	codes = warningCodes(r.Warnings())
	if codes[mesh.WarnChannelUplink] || codes[mesh.WarnChannelDownlink] || codes[mesh.WarnMQTTPublishing] {
		t.Errorf("warnings after fix: %v", r.Warnings())
	}
}

func warningCodes(ws []mesh.Warning) map[mesh.WarningCode]bool {
	m := map[mesh.WarningCode]bool{}
	for _, w := range ws {
		if w.Message == "" {
			panic("empty warning message")
		}
		m[w.Code] = true
	}
	return m
}

func TestRadioWarnings(t *testing.T) {
	fr := meshtest.New()
	fr.Lora.Region = pb.Config_LoRaConfig_UNSET
	fr.Lora.TxEnabled = false
	fr.Licensed = true
	fr.LongName = "Alice's T-Beam"
	fr.ShortName = "ALI"
	// The primary channel is uplinked and there's no OpenAIM channel, so DMs
	// would go on the primary channel.
	fr.Channels[0].Settings.UplinkEnabled = true
	fr.MQTT = &pb.ModuleConfig_MQTTConfig{Enabled: true}
	r := startRadio(t, fr, mesh.RadioConfig{})

	codes := warningCodes(r.Warnings("alice", "  ", "bob.example.com"))
	for _, c := range []mesh.WarningCode{mesh.WarnRegionUnset, mesh.WarnTXDisabled, mesh.WarnLicensed, mesh.WarnNoChannel, mesh.WarnMQTTPublishing, mesh.WarnNodeNameIdentity} {
		if !codes[c] {
			t.Errorf("missing %s in %v", c, r.Warnings("alice"))
		}
	}
	if codes := warningCodes(r.Warnings("bob.example.com")); codes[mesh.WarnNodeNameIdentity] {
		t.Error("name warning for an unrelated handle")
	}

	clean := meshtest.New()
	clean.SetChannel(openAIMChannel(1, testPSK))
	clean.Channels[0].Settings.UplinkEnabled = true // not used by OpenAIM
	clean.MQTT = &pb.ModuleConfig_MQTTConfig{Enabled: true}
	if ws := startRadio(t, clean, mesh.RadioConfig{}).Warnings("alice"); len(ws) != 0 {
		t.Errorf("clean radio warnings: %v", ws)
	}
}

func TestRadioNodeDB(t *testing.T) {
	m, frs := newMeshRadios(t, meshtest.MeshOptions{Seed: 1}, 1, 2, 3)
	m.Chain(1, 2, 3)
	frs[2].LongName = "far node"
	rs := startAll(t, frs, mesh.RadioConfig{})
	a := rs[0]

	if _, ok := a.Node(3); ok {
		t.Fatal("node 3 known before it was heard")
	}
	if self, ok := a.Node(1); !ok || !self.HasPublicKey {
		t.Errorf("self: %+v %v", self, ok)
	}
	before := time.Now().Add(-time.Second)
	if err := rs[2].Broadcast(ctxT(t), []byte("hello from 3")); err != nil {
		t.Fatal(err)
	}
	expectNext(t, a, "hello from 3")
	n, ok := a.Node(3)
	if !ok || n.LastHeard.Before(before) || n.HopsAway != 1 || n.LongName != "far node" || !n.HasPublicKey {
		t.Errorf("node 3: %+v %v", n, ok)
	}

	// A NodeDB push from the radio updates last_heard.
	heard := time.Now().Add(time.Hour).Truncate(time.Second)
	frs[0].UpdateNode(&pb.NodeInfo{Num: 0x77, LastHeard: uint32(heard.Unix()), User: &pb.User{ShortName: "77"}})
	if err := rs[1].Broadcast(ctxT(t), []byte("marker")); err != nil {
		t.Fatal(err)
	}
	expectNext(t, a, "marker")
	if n, ok := a.Node(0x77); !ok || !n.LastHeard.Equal(heard) || n.ShortName != "77" || n.HopsAway != -1 {
		t.Errorf("node 77: %+v %v", n, ok)
	}
	if len(a.Nodes()) != 4 {
		t.Errorf("Nodes() = %v", a.Nodes())
	}
}

// OnNodeHeard sees each node's LastHeard move forward: a packet from a node
// never heard, a NodeInfo with a newer last_heard; not a NodeInfo that
// changes nothing, nor one for our own node.
func TestRadioOnNodeHeard(t *testing.T) {
	_, frs := newMeshRadios(t, meshtest.MeshOptions{Seed: 1}, 1, 2)
	type call struct {
		node       uint32
		prev, last time.Time
	}
	var mu sync.Mutex
	var calls []call
	take := func() []call {
		mu.Lock()
		defer mu.Unlock()
		c := calls
		calls = nil
		return c
	}
	a := startRadio(t, frs[0], mesh.RadioConfig{OnNodeHeard: func(node uint32, prev, last time.Time) {
		mu.Lock()
		calls = append(calls, call{node, prev, last})
		mu.Unlock()
	}})
	b := startRadio(t, frs[1], mesh.RadioConfig{})

	before := time.Now().Add(-time.Second)
	if err := b.Broadcast(ctxT(t), []byte("hello")); err != nil {
		t.Fatal(err)
	}
	expectNext(t, a, "hello")
	if c := take(); len(c) != 1 || c[0].node != 2 || !c[0].prev.IsZero() || c[0].last.Before(before) {
		t.Fatalf("first packet: %+v", c)
	}

	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	newer := old.Add(30 * time.Minute)
	frs[0].UpdateNode(&pb.NodeInfo{Num: 0x55, LastHeard: uint32(old.Unix())})
	frs[0].UpdateNode(&pb.NodeInfo{Num: 0x55, LastHeard: uint32(newer.Unix())})
	frs[0].UpdateNode(&pb.NodeInfo{Num: 0x55, LastHeard: uint32(old.Unix())})     // older: nothing
	frs[0].UpdateNode(&pb.NodeInfo{Num: 0x55, User: &pb.User{ShortName: "55"}})   // no last_heard: nothing
	frs[0].UpdateNode(&pb.NodeInfo{Num: 1, LastHeard: uint32(time.Now().Unix())}) // ours: nothing
	if err := b.Broadcast(ctxT(t), []byte("marker")); err != nil {
		t.Fatal(err)
	}
	expectNext(t, a, "marker")
	var got []call
	for _, c := range take() {
		if c.node == 2 && c.last.After(c.prev) {
			continue // the marker, if it came in a later second
		}
		got = append(got, c)
	}
	want := []call{{0x55, time.Time{}, old}, {0x55, old, newer}}
	if len(got) != len(want) {
		t.Fatalf("calls %+v", got)
	}
	for i := range want {
		if got[i].node != want[i].node || !got[i].prev.Equal(want[i].prev) || !got[i].last.Equal(want[i].last) {
			t.Fatalf("calls %+v, want %+v", got, want)
		}
	}
}

func nextHealth(t *testing.T, r *mesh.Radio, kind mesh.HealthKind) mesh.HealthEvent {
	t.Helper()
	timeout := time.After(waitFor)
	for {
		select {
		case e, ok := <-r.Health():
			if !ok {
				t.Fatalf("Health closed waiting for %v", kind)
			}
			if e.Kind == kind {
				return e
			}
		case <-timeout:
			t.Fatalf("no %v health event", kind)
		}
	}
}

func TestRadioTelemetry(t *testing.T) {
	fr := meshtest.New()
	fr.SetChannel(openAIMChannel(1, testPSK))
	r := startRadio(t, fr, mesh.RadioConfig{})

	tel := r.Telemetry()
	if tel.Region != pb.Config_LoRaConfig_US || tel.ModemPreset != pb.Config_LoRaConfig_LONG_FAST || !tel.UsePreset || tel.HopLimit != 3 || !tel.MetricsAt.IsZero() {
		t.Errorf("initial %+v", tel)
	}

	// Another node's telemetry is ignored.
	payload, _ := proto.Marshal(&pb.Telemetry{Variant: &pb.Telemetry_DeviceMetrics{DeviceMetrics: &pb.DeviceMetrics{ChannelUtilization: proto.Float32(99)}}})
	fr.Deliver(&pb.MeshPacket{From: 0x11111111, To: mesh.BroadcastAddr, PayloadVariant: &pb.MeshPacket_Decoded{Decoded: &pb.Data{Portnum: pb.PortNum_TELEMETRY_APP, Payload: payload}}})
	fr.SetDeviceMetrics(12.5, 3.25)
	e := nextHealth(t, r, mesh.HealthTelemetry)
	if e.Telemetry.ChannelUtilization != 12.5 || e.Telemetry.AirUtilTx != 3.25 || e.Telemetry.MetricsAt.IsZero() {
		t.Errorf("event %+v", e.Telemetry)
	}
	if tel := r.Telemetry(); tel.ChannelUtilization != 12.5 || tel.AirUtilTx != 3.25 {
		t.Errorf("Telemetry() %+v", tel)
	}

	fr.SendLocalStats(&pb.LocalStats{ChannelUtilization: 30, AirUtilTx: 5, NumTxDropped: 2})
	e = nextHealth(t, r, mesh.HealthTelemetry)
	if e.Telemetry.ChannelUtilization != 30 || e.Telemetry.LocalStats.GetNumTxDropped() != 2 {
		t.Errorf("local stats %+v", e.Telemetry)
	}

	if err := r.Broadcast(ctxT(t), []byte("x")); err != nil {
		t.Fatal(err)
	}
	if tel := r.Telemetry(); tel.QueueFree != 15 || tel.QueueMaxlen != 16 || tel.QueueAt.IsZero() {
		t.Errorf("queue %+v", tel)
	}
	e = nextHealth(t, r, mesh.HealthQueue)
	if e.Telemetry.QueueMaxlen != 16 {
		t.Errorf("queue event %+v", e.Telemetry)
	}
}

func TestRadioBackpressure(t *testing.T) {
	fr := meshtest.New()
	fr.SetChannel(openAIMChannel(1, testPSK))
	fr.QueueMaxlen = 6
	fr.PauseTX()
	const backoff = 30 * time.Millisecond
	r := startRadio(t, fr, mesh.RadioConfig{MinQueueFree: 2, QueueBackoff: backoff})
	ctx := ctxT(t)

	// Queue 6: free goes 5, 4, 3, 2, 1 with no waiting (each send sees ≥ 2).
	for i := 0; i < 5; i++ {
		if err := r.Broadcast(ctx, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	// Free is 1 < 2: the next send waits a backoff, then probes (accepted, free 0).
	start := time.Now()
	if err := r.Broadcast(ctx, []byte{5}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < backoff {
		t.Errorf("send with 1 free slot took %v, want ≥ %v", d, backoff)
	}
	if fr.QueueLen() != 6 {
		t.Fatalf("queue len %d", fr.QueueLen())
	}

	// The queue is full: a send waits (probing and being refused) until
	// the radio drains; it must not fail.
	done := make(chan error, 1)
	go func() { done <- r.Broadcast(ctx, []byte{6}) }()
	for len(fr.Sent()) < 7 { // the 7th packet the radio sees is a refused probe
		select {
		case err := <-done:
			t.Fatalf("send finished while queue full: %v", err)
		case <-time.After(time.Millisecond):
		}
	}
	fr.ResumeTX()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if fr.QueueLen() > 6 {
		t.Errorf("queue overfilled: %d", fr.QueueLen())
	}

	// A cancelled context ends the wait.
	fr.PauseTX()
	for fr.QueueLen() < 6 {
		if err := r.Broadcast(ctx, []byte{7}); err != nil {
			t.Fatal(err)
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 3*backoff)
	defer cancel()
	if err := r.Broadcast(cctx, []byte{8}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("full queue with deadline: %v", err)
	}
	fr.ResumeTX()
}

func TestRadioRebootAndReconnect(t *testing.T) {
	fr := meshtest.New()
	r, err := mesh.StartRadio(ctxT(t), fr.Start(), mesh.RadioConfig{})
	if err != nil {
		t.Fatal(err)
	}
	fr.Reboot()
	if e := nextHealth(t, r, mesh.HealthRebooted); !errors.Is(e.Err, mesh.ErrRebooted) {
		t.Errorf("reboot event %+v", e)
	}
	e := nextHealth(t, r, mesh.HealthDisconnected)
	if !errors.Is(e.Err, mesh.ErrRebooted) {
		t.Errorf("disconnect event %+v", e)
	}
	<-r.Done()
	if !errors.Is(r.Err(), mesh.ErrRebooted) {
		t.Errorf("Err = %v", r.Err())
	}
	if _, ok := <-r.Health(); ok {
		t.Error("Health not closed")
	}
	if _, err := r.SendDM(ctxT(t), fr.Peers[0], []byte("x")); err == nil {
		t.Error("send after reboot succeeded")
	}
	r.Close()

	// Reconnect to the same radio.
	r2 := startRadio(t, fr, mesh.RadioConfig{})
	if res, err := r2.SendDM(ctxT(t), fr.Peers[0], []byte("x")); err != nil || res.Status != mesh.DMDelivered {
		t.Fatalf("after reconnect: %+v %v", res, err)
	}
}

func TestRadioDisconnect(t *testing.T) {
	fr := meshtest.New()
	r := startRadio(t, fr, mesh.RadioConfig{})
	fr.Drop()
	e := nextHealth(t, r, mesh.HealthDisconnected)
	if !errors.Is(e.Err, mesh.ErrRadioClosed) || !errors.Is(r.Err(), mesh.ErrRadioClosed) {
		t.Errorf("event err %v, Err %v", e.Err, r.Err())
	}
	if _, ok := <-r.Frames(); ok {
		t.Error("Frames not closed")
	}
	if _, err := r.SendDM(ctxT(t), fr.Peers[0], []byte("x")); !errors.Is(err, mesh.ErrRadioClosed) {
		t.Errorf("send after drop: %v", err)
	}

	// Close is clean.
	r2 := startRadio(t, fr, mesh.RadioConfig{})
	if err := r2.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if r2.Err() != nil {
		t.Errorf("Err after Close = %v", r2.Err())
	}
}

func TestFakeMeshDeterministicLoss(t *testing.T) {
	run := func(seed int64) string {
		m, frs := newMeshRadios(t, meshtest.MeshOptions{Seed: seed, Retransmissions: -1, AckTimeout: 5 * time.Millisecond}, 0xA, 0xB)
		m.SetLoss(0xA, 0xB, 0.5)
		rs := startAll(t, frs, mesh.RadioConfig{})
		var out []byte
		for i := 0; i < 24; i++ {
			res, err := rs[0].SendDM(ctxT(t), 0xB, []byte{byte(i)})
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, "x."[b2i(res.Status == mesh.DMDelivered)])
		}
		return string(out)
	}
	a, b, c := run(1), run(1), run(2)
	if a != b {
		t.Errorf("same seed, different outcomes:\n%s\n%s", a, b)
	}
	if a == c {
		t.Errorf("seeds 1 and 2 gave the same outcomes %s", a)
	}
	if !bytes.ContainsRune([]byte(a), '.') || !bytes.ContainsRune([]byte(a), 'x') {
		t.Errorf("50%% loss gave %s", a)
	}

	// With retransmissions, the same lossy link delivers far more.
	m, frs := newMeshRadios(t, meshtest.MeshOptions{Seed: 1, Retransmissions: 6, AckTimeout: 5 * time.Millisecond}, 0xA, 0xB)
	m.SetLoss(0xA, 0xB, 0.5)
	rs := startAll(t, frs, mesh.RadioConfig{})
	delivered := map[byte]bool{}
	for i := 0; i < 24; i++ {
		res, err := rs[0].SendDM(ctxT(t), 0xB, []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status == mesh.DMDelivered {
			delivered[byte(i)] = true
		}
	}
	if len(delivered) < 18 {
		t.Errorf("only %d/24 delivered with retries", len(delivered))
	}
	// B's client saw each frame at most once, and every acked one.
	m.SetLoss(0xA, 0xB, 0)
	if err := rs[0].Broadcast(ctxT(t), []byte("end")); err != nil {
		t.Fatal(err)
	}
	got := map[byte]bool{}
	for {
		f := recvFrame(t, rs[1])
		if string(f.Frame) == "end" {
			break
		}
		if got[f.Frame[0]] {
			t.Errorf("frame %d delivered twice", f.Frame[0])
		}
		got[f.Frame[0]] = true
	}
	for i := range delivered {
		if !got[i] {
			t.Errorf("acked frame %d never reached B's client", i)
		}
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestParseSpec(t *testing.T) {
	for in, want := range map[string]mesh.Spec{
		"/dev/ttyUSB0":             {Serial: "/dev/ttyUSB0"},
		"serial:/dev/cu.usbmodem1": {Serial: "/dev/cu.usbmodem1"},
		"COM3":                     {Serial: "COM3"},
		"tcp:192.168.1.5":          {TCP: "192.168.1.5"},
		"tcp:radio.local:4403":     {TCP: "radio.local:4403"},
		"tcp://[fe80::1]:4403":     {TCP: "[fe80::1]:4403"},
		"  tcp:10.0.0.2:14403 \n":  {TCP: "10.0.0.2:14403"},
	} {
		got, err := mesh.ParseSpec(in)
		if err != nil || got != want {
			t.Errorf("ParseSpec(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "tcp:", "serial:", "radio.local"} {
		if _, err := mesh.ParseSpec(bad); err == nil {
			t.Errorf("ParseSpec(%q) accepted", bad)
		}
	}
}

func TestOpenRadioTCP(t *testing.T) {
	ln, err := listenLocal()
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	fr := meshtest.New()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			fr.Serve(c)
		}
	}()
	r, err := mesh.OpenRadio(ctxT(t), "tcp:"+ln.Addr().String(), mesh.RadioConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.MyNodeNum() != fr.MyNode {
		t.Errorf("node %08x", r.MyNodeNum())
	}
}

func listenLocal() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
