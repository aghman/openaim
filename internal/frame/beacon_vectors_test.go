package frame

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/aghman/openaim/internal/identity"
)

const beaconVectorsPath = "../../spec/vectors/beacon_v1.json"

// BeaconVectors are the golden vectors for BEACON frames (spec/wire.md §12).
// Everything is hex unless noted. spec/vectors/verify_beacon_v1.py recomputes
// every byte with the Python standard library.
type BeaconVectors struct {
	Comment   string `json:"comment"`
	AliceSeed string `json:"alice_seed"`
	AliceEd   string `json:"alice_ed25519"`
	// Day is the day of the beacons, and the receiver's day: its tag table
	// covers day − 1 to day + 1.
	Day     uint32              `json:"day"`
	Keys    []BeaconKeyVector   `json:"keys"`
	Beacons []BeaconFrameVector `json:"beacons"`
}

// BeaconKeyVector is one of Alice's presence keys and what derives from it.
type BeaconKeyVector struct {
	Name        string         `json:"name"`
	PresenceKey string         `json:"presence_key"`
	KSiv        string         `json:"k_siv"`
	BeaconSeed  string         `json:"beacon_seed"`
	BeaconKey   string         `json:"beacon_key"` // what BUDDY_ACCEPT carries
	Tags        []BeaconDayTag `json:"presence_tags"`
}

// BeaconDayTag is a presence tag for one day.
type BeaconDayTag struct {
	Day uint32 `json:"day"`
	Tag string `json:"tag"`
}

// BeaconFrameVector is one beacon Alice seals.
type BeaconFrameVector struct {
	Name          string `json:"name"`
	Key           string `json:"key"` // a BeaconKeyVector name
	Flags         uint8  `json:"flags"`
	Time          uint32 `json:"timestamp"`
	State         uint32 `json:"state"`
	IdleMinutes   uint32 `json:"idle_minutes"`
	AwayRev       uint32 `json:"away_rev"`
	MyMeshNode    uint32 `json:"my_mesh_node"`
	Body          string `json:"body"` // the PRESENCE protobuf
	Inner         string `json:"inner"`
	PresenceTag   string `json:"presence_tag"`
	Block         string `json:"block"`
	SignedMessage string `json:"signed_message"`
	Signature     string `json:"signature"`
	Plaintext     string `json:"plaintext"`
	MsgID         string `json:"msg_id"`
	KBeacon       string `json:"k_beacon"`
	Frame         string `json:"frame"`
}

func buildBeaconVectors(t *testing.T) BeaconVectors {
	t.Helper()
	aseed := bytes.Repeat([]byte{0xA1}, 32) // Alice of v1.json
	alice, err := identity.FromSeed(aseed)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	day := Day(at)
	ap := alice.Public()
	v := BeaconVectors{
		Comment:   "OpenAIM wire draft v1 BEACON vectors (spec/wire.md §12). Not frozen: changes until the end of M2.",
		AliceSeed: hex.EncodeToString(aseed), AliceEd: hex.EncodeToString(ap[:]), Day: day,
	}
	senders := map[string]*BeaconSender{}
	for _, kc := range []struct {
		name string
		pk   []byte
	}{
		{"current", bytes.Repeat([]byte{0x9E}, 32)},
		{"previous", bytes.Repeat([]byte{0x9D}, 32)},
	} {
		s := beaconSender(t, alice, kc.pk)
		senders[kc.name] = s
		vk := s.VerifyKey()
		kv := BeaconKeyVector{
			Name: kc.name, PresenceKey: hex.EncodeToString(kc.pk), KSiv: hex.EncodeToString(s.key.SIV[:]),
			BeaconSeed: hex.EncodeToString(beaconSeed(aseed, kc.pk)), BeaconKey: hex.EncodeToString(vk[:]),
		}
		for d := day - 1; d <= day+1; d++ {
			tag := s.key.Tag(d)
			kv.Tags = append(kv.Tags, BeaconDayTag{Day: d, Tag: hex.EncodeToString(tag[:])})
		}
		v.Keys = append(v.Keys, kv)
	}
	ts := Timestamp(at)
	for _, b := range []struct {
		name                   string
		key                    string
		flags                  Flags
		time                   uint32
		state, idle, rev, node uint32
	}{
		{"online, with a mesh node", "current", 0, ts, 1, 0, 0, 0x0A0B0C0D},
		{"away, idle 42 minutes, new away message", "current", 0, ts + 60, 2, 42, 7, 0x0A0B0C0D},
		{"signing off, no mesh node", "current", 0, ts + 120, 3, 0, 0, 0},
		{"largest presence", "current", 0, ts + 180, 2, 525_600, 0xFFFFFFFF, 0xFFFFFFFF},
		{"clock unsynced", "current", FlagClockUnsynced, ts + 240, 1, 0, 0, 0x0A0B0C0D},
		{"under the previous key, before rotating", "previous", 0, ts - 30, 1, 0, 0, 0x0A0B0C0D},
	} {
		s := senders[b.key]
		in := Inner{Type: Presence, Flags: b.flags, Time: b.time, Body: presenceBody(b.state, b.idle, b.rev, b.node)}
		inner := in.Marshal()
		sb, err := s.Seal(inner)
		if err != nil {
			t.Fatal(err)
		}
		h, _ := ParseBeaconHeader(sb.Frame)
		kb := s.key.beaconKey(h.Tag, h.MsgID)
		pt, err := aeadFor(kb).Open(nil, nonce(0), sb.Frame[beaconHeaderLen:], sb.Frame[:beaconHeaderLen])
		if err != nil {
			t.Fatal(err)
		}
		block := pt[:beaconBlockLen]
		v.Beacons = append(v.Beacons, BeaconFrameVector{
			Name: b.name, Key: b.key, Flags: uint8(b.flags), Time: b.time,
			State: b.state, IdleMinutes: b.idle, AwayRev: b.rev, MyMeshNode: b.node,
			Body: hex.EncodeToString(in.Body), Inner: hex.EncodeToString(inner), PresenceTag: hex.EncodeToString(sb.Tag[:]),
			Block: hex.EncodeToString(block), SignedMessage: hex.EncodeToString(beaconSigMessage(sb.Tag, block)),
			Signature: hex.EncodeToString(pt[beaconBlockLen:]), Plaintext: hex.EncodeToString(pt),
			MsgID: hex.EncodeToString(sb.MsgID[:]), KBeacon: hex.EncodeToString(kb), Frame: hex.EncodeToString(sb.Frame),
		})
	}
	return v
}

func TestBeaconGoldenVectors(t *testing.T) {
	got := buildBeaconVectors(t)
	b, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if *update {
		if err := os.WriteFile(beaconVectorsPath, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(beaconVectorsPath)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/frame -run TestBeaconGoldenVectors -update)", err)
	}
	if !bytes.Equal(want, b) {
		t.Fatalf("output differs from %s; if the wire format change is intended, rerun with -update and say so in spec/wire.md", beaconVectorsPath)
	}

	// Bob opens every beacon from the file, holding Alice's current and
	// previous keys as her BUDDY_ACCEPTs gave them to him.
	var v BeaconVectors
	if err := json.Unmarshal(want, &v); err != nil {
		t.Fatal(err)
	}
	var keys []BeaconKeys
	for _, k := range v.Keys {
		pk, _ := hex.DecodeString(k.PresenceKey)
		bk, _ := hex.DecodeString(k.BeaconKey)
		vk, err := identity.ParsePublicKey(bk)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, BeaconKeys{Presence: pk, Verify: vk})
	}
	for _, bv := range v.Beacons {
		f, _ := hex.DecodeString(bv.Frame)
		r := beaconReceiver(t, TimeOf(bv.Time), buddyOf("alice", keys...))
		got, err := r.Accept(f)
		if err != nil {
			t.Fatalf("%s: %v", bv.Name, err)
		}
		inner, _ := hex.DecodeString(bv.Inner)
		if len(got) != 1 || !bytes.Equal(got[0].Inner.Marshal(), inner) {
			t.Fatalf("%s: got %+v", bv.Name, got)
		}
	}
}
