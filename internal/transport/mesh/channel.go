package mesh

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/aghman/openaim/internal/meshpb"
)

// maxChannels is the firmware's MAX_NUM_CHANNELS: slot 0 is the primary
// channel, 1–7 secondaries.
const maxChannels = 8

// passkeyLifetime is how long the firmware honours an admin session passkey
// (admin.proto: "Key expires after 300 seconds"); we refresh well before.
const passkeyLifetime = 240 * time.Second

var (
	// ErrNoFreeChannelSlot: all seven secondary channel slots are in use.
	ErrNoFreeChannelSlot = errors.New("mesh: no free channel slot for the OpenAIM channel")
	// ErrChannelNotVerified: the radio didn't report the channel as we set it.
	ErrChannelNotVerified = errors.New("mesh: radio did not confirm the channel settings")
)

// ChannelOptions controls EnsureChannel.
type ChannelOptions struct {
	// Create the channel if the radio doesn't have one by that name.
	Create bool
	// PSK for a created channel: 16 or 32 bytes. Nil means a fresh random
	// 32-byte key. Radios only exchange broadcasts on a channel whose name
	// and PSK both match, so OpenAIM users who should hear each other's
	// broadcasts must share it.
	PSK []byte
}

// ChannelStatus describes the OpenAIM channel on the radio.
type ChannelStatus struct {
	Index   uint32
	Name    string
	Created bool // EnsureChannel just created it
	// MQTT bridging. Both are false on a channel we created; an existing
	// channel with either on is reported, not changed (see FixChannelMQTT).
	UplinkEnabled   bool
	DownlinkEnabled bool
}

// EnsureChannel finds the OpenAIM channel by name, or creates it in a free
// secondary slot (with opts.Create) with MQTT uplink and downlink off. An
// existing channel is never changed: if it is MQTT-bridged the status says
// so, Warnings reports it, and FixChannelMQTT turns the bridging off.
func (r *Radio) EnsureChannel(ctx context.Context, opts ChannelOptions) (ChannelStatus, error) {
	snap := r.c.Snapshot()
	if ch := findChannel(&snap, r.cfg.ChannelName); ch != nil {
		r.setChannelIndex(ch.GetIndex())
		return statusOf(ch, false), nil
	}
	if !opts.Create {
		return ChannelStatus{}, ErrNoChannel
	}
	psk := opts.PSK
	switch {
	case psk == nil:
		psk = make([]byte, 32)
		if _, err := rand.Read(psk); err != nil {
			return ChannelStatus{}, err
		}
	case len(psk) != 16 && len(psk) != 32:
		return ChannelStatus{}, fmt.Errorf("mesh: channel PSK must be 16 or 32 bytes, got %d", len(psk))
	}

	// Pick a slot the snapshot shows free, and confirm with the radio (which
	// also gets us a fresh session passkey for the set).
	var slot *pb.Channel
	for i := int32(1); i < maxChannels && slot == nil; i++ {
		if ch, ok := snap.Channels[i]; ok && ch.GetRole() != pb.Channel_DISABLED {
			continue
		}
		cur, err := r.getChannel(ctx, i)
		if err != nil {
			return ChannelStatus{}, err
		}
		if cur.GetRole() == pb.Channel_DISABLED {
			slot = cur
		} else {
			r.c.setChannel(cur)
		}
	}
	if slot == nil {
		return ChannelStatus{}, ErrNoFreeChannelSlot
	}

	want := &pb.Channel{
		Index: slot.GetIndex(),
		Role:  pb.Channel_SECONDARY,
		Settings: &pb.ChannelSettings{
			Name:            r.cfg.ChannelName,
			Psk:             psk,
			UplinkEnabled:   false,
			DownlinkEnabled: false,
			// Never share position on this channel.
			ModuleSettings: &pb.ModuleSettings{PositionPrecision: 0},
		},
	}
	if err := r.setChannel(ctx, want); err != nil {
		return ChannelStatus{}, err
	}
	got, err := r.verifyChannel(ctx, want)
	if err != nil {
		return ChannelStatus{}, err
	}
	r.c.setChannel(got)
	r.setChannelIndex(got.GetIndex())
	return statusOf(got, true), nil
}

// FixChannelMQTT turns MQTT uplink and downlink off on the OpenAIM channel,
// keeping its name and PSK. Only call it when the user agreed: someone may
// have bridged the channel on purpose.
func (r *Radio) FixChannelMQTT(ctx context.Context) (ChannelStatus, error) {
	idx, ok := r.ChannelIndex()
	if !ok {
		return ChannelStatus{}, ErrNoChannel
	}
	cur, err := r.getChannel(ctx, int32(idx))
	if err != nil {
		return ChannelStatus{}, err
	}
	if cur.GetSettings().GetName() != r.cfg.ChannelName || cur.GetRole() == pb.Channel_DISABLED {
		return ChannelStatus{}, fmt.Errorf("%w: slot %d changed under us", ErrNoChannel, idx)
	}
	if !cur.GetSettings().GetUplinkEnabled() && !cur.GetSettings().GetDownlinkEnabled() {
		r.c.setChannel(cur)
		return statusOf(cur, false), nil
	}
	want := proto.Clone(cur).(*pb.Channel)
	want.Settings.UplinkEnabled = false
	want.Settings.DownlinkEnabled = false
	if err := r.setChannel(ctx, want); err != nil {
		return ChannelStatus{}, err
	}
	got, err := r.verifyChannel(ctx, want)
	if err != nil {
		return ChannelStatus{}, err
	}
	r.c.setChannel(got)
	return statusOf(got, false), nil
}

func statusOf(ch *pb.Channel, created bool) ChannelStatus {
	return ChannelStatus{
		Index:           uint32(ch.GetIndex()),
		Name:            ch.GetSettings().GetName(),
		Created:         created,
		UplinkEnabled:   ch.GetSettings().GetUplinkEnabled(),
		DownlinkEnabled: ch.GetSettings().GetDownlinkEnabled(),
	}
}

func (r *Radio) setChannelIndex(i int32) {
	r.mu.Lock()
	r.chIndex = i
	r.mu.Unlock()
}

func (r *Radio) verifyChannel(ctx context.Context, want *pb.Channel) (*pb.Channel, error) {
	got, err := r.getChannel(ctx, want.GetIndex())
	if err != nil {
		return nil, err
	}
	gs, ws := got.GetSettings(), want.GetSettings()
	if got.GetRole() != want.GetRole() || gs.GetName() != ws.GetName() ||
		gs.GetUplinkEnabled() != ws.GetUplinkEnabled() || gs.GetDownlinkEnabled() != ws.GetDownlinkEnabled() {
		return nil, fmt.Errorf("%w: slot %d is %v %q uplink=%v downlink=%v", ErrChannelNotVerified,
			got.GetIndex(), got.GetRole(), gs.GetName(), gs.GetUplinkEnabled(), gs.GetDownlinkEnabled())
	}
	return got, nil
}

// getChannel asks the radio for one channel slot.
func (r *Radio) getChannel(ctx context.Context, index int32) (*pb.Channel, error) {
	// get_channel_request is index+1, so that slot 0 isn't "unset".
	resp, err := r.adminCall(ctx, &pb.AdminMessage{
		PayloadVariant: &pb.AdminMessage_GetChannelRequest{GetChannelRequest: uint32(index) + 1},
	}, true)
	if err != nil {
		return nil, fmt.Errorf("get channel %d: %w", index, err)
	}
	ch := resp.GetGetChannelResponse()
	if ch == nil {
		return nil, fmt.Errorf("get channel %d: unexpected admin response %T", index, resp.GetPayloadVariant())
	}
	if ch.GetIndex() != index {
		return nil, fmt.Errorf("get channel %d: radio answered for slot %d", index, ch.GetIndex())
	}
	return ch, nil
}

// setChannel writes one channel slot. Firmware 2.5+ wants the session
// passkey from a recent get response on every set.
func (r *Radio) setChannel(ctx context.Context, ch *pb.Channel) error {
	r.mu.Lock()
	fresh := r.passkey != nil && time.Since(r.passkeyAt) < passkeyLifetime
	r.mu.Unlock()
	if !fresh {
		// Any get refreshes the passkey.
		if _, err := r.getChannel(ctx, 0); err != nil {
			return err
		}
	}
	r.mu.Lock()
	key := r.passkey
	r.mu.Unlock()
	_, err := r.adminCall(ctx, &pb.AdminMessage{
		SessionPasskey: key,
		PayloadVariant: &pb.AdminMessage_SetChannel{SetChannel: ch},
	}, false)
	if err != nil {
		return fmt.Errorf("set channel %d: %w", ch.GetIndex(), err)
	}
	return nil
}

// adminCall sends an AdminMessage to our own radio on ADMIN_APP with
// want_response. A get (wantReply) completes on the admin response; a set
// completes on the radio's routing ack. A NAK is an error.
func (r *Radio) adminCall(ctx context.Context, m *pb.AdminMessage, wantReply bool) (*pb.AdminMessage, error) {
	payload, err := proto.Marshal(m)
	if err != nil {
		return nil, err
	}
	id := randUint32()
	reply := make(chan *pb.AdminMessage, 1)
	r.mu.Lock()
	r.admin[id] = reply
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.admin, id)
		r.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(ctx, r.cfg.AdminTimeout)
	defer cancel()
	p, err := r.submit(ctx, SendRequest{
		ID: id, To: r.myNode, Channel: 0, PortNum: pb.PortNum_ADMIN_APP, Payload: payload, WantResponse: true,
	})
	if err != nil {
		return nil, err
	}
	defer r.c.Forget(p)

	done := p.Done()
	for {
		select {
		case resp, ok := <-reply:
			if !ok {
				return nil, r.stopErr()
			}
			return resp, nil
		case <-done:
			res := p.Result()
			if res.Ack == AckNak {
				return nil, &NakError{Reason: res.Reason}
			}
			if !wantReply {
				return nil, nil
			}
			done = nil // an ack for a get: keep waiting for the response
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-r.done:
			return nil, r.stopErr()
		}
	}
}

// onAdmin routes an admin response to its caller and keeps the passkey.
func (r *Radio) onAdmin(pkt *pb.MeshPacket) {
	if pkt.GetFrom() != r.myNode && pkt.GetFrom() != 0 {
		return // only our own radio administers us
	}
	d := pkt.GetDecoded()
	var m pb.AdminMessage
	if proto.Unmarshal(d.GetPayload(), &m) != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if k := m.GetSessionPasskey(); len(k) > 0 {
		r.passkey, r.passkeyAt = k, time.Now()
	}
	if ch, ok := r.admin[d.GetRequestId()]; ok {
		delete(r.admin, d.GetRequestId())
		ch <- &m
	}
}

// WarningCode identifies a radio warning.
type WarningCode string

const (
	WarnRegionUnset      WarningCode = "region-unset"
	WarnTXDisabled       WarningCode = "tx-disabled"
	WarnLicensed         WarningCode = "licensed-mode"
	WarnNoChannel        WarningCode = "no-openaim-channel"
	WarnChannelUplink    WarningCode = "channel-mqtt-uplink"
	WarnChannelDownlink  WarningCode = "channel-mqtt-downlink"
	WarnMQTTPublishing   WarningCode = "mqtt-publishing"
	WarnNodeNameIdentity WarningCode = "node-name-identifies-user"
)

// Warning is a human-readable problem with the radio's setup.
type Warning struct {
	Code    WarningCode
	Message string
}

func (w Warning) String() string { return w.Message }

// Warnings checks the radio's setup for things that hurt OpenAIM's privacy or
// stop it working (design §6.2). identities are strings that would link the
// radio to the user (handle, display name); the node's long and short names
// are checked for them, case-insensitively.
func (r *Radio) Warnings(identities ...string) []Warning {
	snap := r.c.Snapshot()
	var out []Warning
	add := func(code WarningCode, format string, a ...any) {
		out = append(out, Warning{Code: code, Message: fmt.Sprintf(format, a...)})
	}

	lora := snap.LoRa()
	if lora.GetRegion() == pb.Config_LoRaConfig_UNSET {
		add(WarnRegionUnset, "The radio's LoRa region is unset, so it won't transmit. Set the region for your country in the Meshtastic app.")
	}
	if lora != nil && !lora.GetTxEnabled() {
		add(WarnTXDisabled, "The radio's transmitter is disabled (lora.tx_enabled is off).")
	}
	self := snap.Self().GetUser()
	if self.GetIsLicensed() {
		add(WarnLicensed, "The radio is in licensed (ham) mode, which turns off Meshtastic encryption; OpenAIM frames stay end-to-end encrypted, but amateur rules may forbid them.")
	}

	used := map[int32]bool{}
	ch := findChannel(&snap, r.cfg.ChannelName)
	if ch == nil {
		add(WarnNoChannel, "The radio has no %q channel, so OpenAIM can't broadcast (presence beacons, rooms, unknown-node fallback).", r.cfg.ChannelName)
	} else {
		used[ch.GetIndex()] = true
		s := ch.GetSettings()
		if s.GetUplinkEnabled() {
			add(WarnChannelUplink, "The %q channel (slot %d) has MQTT uplink on: an MQTT gateway would publish its frames to the internet, making them easy to collect and replay.", s.GetName(), ch.GetIndex())
		}
		if s.GetDownlinkEnabled() {
			add(WarnChannelDownlink, "The %q channel (slot %d) has MQTT downlink on: frames from the internet would be transmitted on your mesh.", s.GetName(), ch.GetIndex())
		}
	}
	if ch == nil || r.cfg.DMOnPrimary {
		used[0] = true // DMs fall back to the primary channel
	}
	if mqtt := snap.MQTT(); mqtt.GetEnabled() {
		for idx := int32(0); idx < maxChannels; idx++ {
			c, ok := snap.Channels[idx]
			if !ok || !used[idx] || c.GetRole() == pb.Channel_DISABLED || !c.GetSettings().GetUplinkEnabled() {
				continue
			}
			add(WarnMQTTPublishing, "MQTT is enabled on the radio and channel %d (%q), which OpenAIM uses, is uplinked: OpenAIM frames are being published to the MQTT server.", idx, c.GetSettings().GetName())
		}
	}

	for _, id := range identities {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		lid := strings.ToLower(id)
		for _, name := range []string{self.GetLongName(), self.GetShortName()} {
			if name != "" && strings.Contains(strings.ToLower(name), lid) {
				add(WarnNodeNameIdentity, "The radio's Meshtastic name %q contains %q. Meshtastic broadcasts node names in the clear, linking this radio to you; pick a nondescript name.", name, id)
				break
			}
		}
	}
	return out
}
