package frame

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/aghman/openaim/internal/identity"
)

// presenceBody hand-encodes a PRESENCE body (state = 1, idle_minutes = 2,
// away_rev = 3, my_mesh_node = 4 as fixed32), omitting zero fields as
// deterministic proto3 does. internal/frame doesn't import internal/body.
func presenceBody(state, idle, rev, node uint32) []byte {
	var b []byte
	if state != 0 {
		b = binary.AppendUvarint(append(b, 1<<3|0), uint64(state))
	}
	if idle != 0 {
		b = binary.AppendUvarint(append(b, 2<<3|0), uint64(idle))
	}
	if rev != 0 {
		b = binary.AppendUvarint(append(b, 3<<3|0), uint64(rev))
	}
	if node != 0 {
		b = binary.LittleEndian.AppendUint32(append(b, 4<<3|5), node)
	}
	return b
}

func presenceInner(at time.Time, state, idle, rev, node uint32) Inner {
	return Inner{Type: Presence, Time: Timestamp(at), Body: presenceBody(state, idle, rev, node)}
}

func presenceKeyBytes(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func beaconSender(t testing.TB, id *identity.Identity, pk []byte) *BeaconSender {
	t.Helper()
	s, err := NewBeaconSender(id, pk)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sealBeacon(t testing.TB, s *BeaconSender, in Inner) []byte {
	t.Helper()
	sb, err := s.Seal(in.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	return sb.Frame
}

// beaconReceiver is Bob's receiver for the given buddies at time now.
func beaconReceiver(t testing.TB, now time.Time, buddies ...BeaconBuddy) *BeaconReceiver {
	t.Helper()
	tab, err := NewBeaconTable(now, buddies)
	if err != nil {
		t.Fatal(err)
	}
	return &BeaconReceiver{Keys: tab, Newest: &MemBeaconNewest{}, Now: func() time.Time { return now }}
}

func buddyOf(id any, keys ...BeaconKeys) BeaconBuddy { return BeaconBuddy{ID: id, Keys: keys} }

func keysOf(s *BeaconSender, pk []byte) BeaconKeys {
	return BeaconKeys{Presence: pk, Verify: s.VerifyKey()}
}

func TestBeaconCapacity(t *testing.T) {
	// spec/wire.md §12.2: 17 B header, 31 B block, 64 B signature, 16 B tag.
	if BeaconLen != 128 || beaconHeaderLen+beaconBlockLen+beaconSigLen+tagLen != BeaconLen || BeaconMaxInner != 30 {
		t.Fatalf("len %d, max inner %d", BeaconLen, BeaconMaxInner)
	}
	// The largest valid PRESENCE (spec/wire.md §6.1 limits) fits with room
	// to spare.
	in := presenceInner(testNow, 3, 525_600, 0xFFFFFFFF, 0xFFFFFFFF)
	if n := len(in.Marshal()); n != 24 || n > BeaconMaxInner {
		t.Fatalf("largest presence inner is %d B", n)
	}
}

func TestBeaconRoundTrip(t *testing.T) {
	alice := fcIdentity(t, 1)
	pk := presenceKeyBytes(0x5A)
	s := beaconSender(t, alice, pk)
	r := beaconReceiver(t, testNow, buddyOf("alice", keysOf(s, pk)))
	for i, in := range []Inner{
		presenceInner(testNow, 1, 0, 0, 0x0A0B0C0D),
		presenceInner(testNow.Add(time.Second), 2, 42, 7, 0x0A0B0C0D),
		presenceInner(testNow.Add(2*time.Second), 3, 0, 0, 0),
		presenceInner(testNow.Add(3*time.Second), 2, 525_600, 0xFFFFFFFF, 0xFFFFFFFF),
		{Type: Presence, Flags: FlagClockUnsynced, Time: Timestamp(testNow) + 4, Body: presenceBody(1, 0, 0, 1)},
	} {
		f := sealBeacon(t, s, in)
		if len(f) != BeaconLen {
			t.Fatalf("beacon %d is %d bytes; every beacon is %d", i, len(f), BeaconLen)
		}
		got, err := r.Accept(f)
		if err != nil {
			t.Fatalf("beacon %d: %v", i, err)
		}
		if len(got) != 1 || got[0].ID != "alice" || !bytes.Equal(got[0].Inner.Marshal(), in.Marshal()) {
			t.Fatalf("beacon %d: got %+v", i, got)
		}
		if got[0].Tag != s.key.Tag(Day(testNow)) {
			t.Fatalf("beacon %d: tag %s", i, got[0].Tag)
		}
	}
}

func TestBeaconKeyDerivation(t *testing.T) {
	alice, bob := fcIdentity(t, 1), fcIdentity(t, 2)
	pk1, pk2 := presenceKeyBytes(1), presenceKeyBytes(2)
	a1, _ := BeaconKey(alice, pk1)
	a1b, _ := BeaconKey(alice, pk1)
	a2, _ := BeaconKey(alice, pk2)
	b1, _ := BeaconKey(bob, pk1)
	ak := alice.Public()
	switch {
	case a1 != a1b:
		t.Fatal("beacon key isn't deterministic")
	case a1 == a2:
		t.Fatal("beacon key doesn't change with the presence key")
	case a1 == b1:
		t.Fatal("two identities with one presence key share a beacon key")
	case a1 == ak:
		t.Fatal("beacon key is the identity key")
	}
	if _, err := identity.ParsePublicKey(a1[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := NewBeaconSender(alice, make([]byte, 31)); err == nil {
		t.Fatal("31-byte presence key accepted")
	}
}

func TestBeaconSealRejects(t *testing.T) {
	s := beaconSender(t, fcIdentity(t, 1), presenceKeyBytes(0x5A))
	ok := presenceInner(testNow, 1, 0, 0, 0)
	for name, in := range map[string]Inner{
		"IM":            {Type: IM, Time: ok.Time, Body: []byte("hi")},
		"seq 1":         {Type: Presence, Time: ok.Time, Seq: 1, Body: ok.Body},
		"ack requested": {Type: Presence, Time: ok.Time, Flags: FlagAckRequested, Body: ok.Body},
		"compressed":    {Type: Presence, Time: ok.Time, Flags: FlagCompressed, Body: ok.Body},
		"too long":      {Type: Presence, Time: ok.Time, Body: bytes.Repeat([]byte{0x08}, BeaconMaxInner-6)},
	} {
		if _, err := s.Seal(in.Marshal()); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
	if _, err := s.Seal([]byte{3, 0, 0}); err == nil {
		t.Error("short inner sealed")
	}
	full := Inner{Type: Presence, Time: ok.Time, Body: bytes.Repeat([]byte{0x08}, BeaconMaxInner-7)}
	if _, err := s.Seal(full.Marshal()); err != nil {
		t.Errorf("a %d-byte inner: %v", BeaconMaxInner, err)
	}
}

// A receiver that doesn't hold the presence key, or holds it with the wrong
// beacon key, rejects the beacon.
func TestBeaconWrongKey(t *testing.T) {
	alice, mallory := fcIdentity(t, 1), fcIdentity(t, 3)
	pk := presenceKeyBytes(0x5A)
	s := beaconSender(t, alice, pk)
	f := sealBeacon(t, s, presenceInner(testNow, 1, 0, 0, 0))

	other := presenceKeyBytes(0x5B)
	r := beaconReceiver(t, testNow, buddyOf("alice", BeaconKeys{Presence: other, Verify: s.VerifyKey()}))
	if _, err := r.Accept(f); !errors.Is(err, ErrUnknownTag) {
		t.Fatalf("other presence key: %v", err)
	}
	wrongVerify, _ := BeaconKey(mallory, pk)
	r = beaconReceiver(t, testNow, buddyOf("alice", BeaconKeys{Presence: pk, Verify: wrongVerify}))
	if _, err := r.Accept(f); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong beacon key: %v", err)
	}
	// The identity key isn't the beacon key either.
	r = beaconReceiver(t, testNow, buddyOf("alice", BeaconKeys{Presence: pk, Verify: alice.Public()}))
	if _, err := r.Accept(f); !errors.Is(err, ErrAuth) {
		t.Fatalf("identity key as beacon key: %v", err)
	}
}

// The tag table covers the receiver's day ± 1, and the beacon's tag must be
// for its own timestamp's day.
func TestBeaconDays(t *testing.T) {
	alice := fcIdentity(t, 1)
	pk := presenceKeyBytes(0x5A)
	s := beaconSender(t, alice, pk)
	midnight := Epoch.Add(time.Duration(Day(testNow)+1) * 24 * time.Hour)

	f := sealBeacon(t, s, presenceInner(testNow, 1, 0, 0, 0))
	for _, c := range []struct {
		name string
		now  time.Time
		want error
	}{
		{"same day", testNow, nil},
		{"receiver 9 minutes behind", testNow.Add(-9 * time.Minute), nil},
		{"receiver a day ahead", testNow.Add(24 * time.Hour), nil},
		{"receiver two days ahead", testNow.Add(48 * time.Hour), ErrUnknownTag},
		// The tag is in the table (day + 1), but the timestamp is a day ahead.
		{"receiver a day behind", testNow.Add(-24 * time.Hour), ErrStale},
		{"receiver two days behind", testNow.Add(-48 * time.Hour), ErrUnknownTag},
	} {
		_, err := beaconReceiver(t, c.now, buddyOf("alice", keysOf(s, pk))).Accept(f)
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}

	// Sender just past midnight, receiver just before: tomorrow's tag is in
	// the table, and 5 minutes ahead is inside the window.
	early := sealBeacon(t, s, presenceInner(midnight.Add(2*time.Minute), 1, 0, 0, 0))
	if _, err := beaconReceiver(t, midnight.Add(-3*time.Minute), buddyOf("alice", keysOf(s, pk))).Accept(early); err != nil {
		t.Fatalf("across midnight: %v", err)
	}
	// 11 minutes ahead is outside it.
	ahead := sealBeacon(t, s, presenceInner(midnight.Add(time.Minute), 1, 0, 0, 0))
	if _, err := beaconReceiver(t, midnight.Add(-10*time.Minute), buddyOf("alice", keysOf(s, pk))).Accept(ahead); !errors.Is(err, ErrStale) {
		t.Fatalf("11 minutes ahead: %v", err)
	}

	// A beacon whose timestamp is on another day than its tag is refused,
	// even signed. Alice's own code can't make one, so build it by hand.
	in := presenceInner(testNow, 1, 0, 0, 0)
	block := make([]byte, beaconBlockLen)
	block[0] = byte(len(in.Marshal()))
	copy(block[1:], in.Marshal())
	tag := s.key.Tag(Day(testNow) + 1)
	pt := append(bytes.Clone(block), ed25519.Sign(s.priv, beaconSigMessage(tag, block))...)
	bad := sealBeaconPlaintext(s.key, tag, pt).Frame
	if _, err := beaconReceiver(t, testNow, buddyOf("alice", keysOf(s, pk))).Accept(bad); !errors.Is(err, ErrMalformed) {
		t.Fatalf("day mismatch: %v", err)
	}
}

func TestBeaconTampering(t *testing.T) {
	alice := fcIdentity(t, 1)
	pk := presenceKeyBytes(0x5A)
	s := beaconSender(t, alice, pk)
	f := sealBeacon(t, s, presenceInner(testNow, 1, 0, 0, 0x0A0B0C0D))
	for i := range f {
		for _, bit := range []byte{0x01, 0x80} {
			bad := bytes.Clone(f)
			bad[i] ^= bit
			if got, err := beaconReceiver(t, testNow, buddyOf("alice", keysOf(s, pk))).Accept(bad); err == nil {
				t.Fatalf("byte %d ^%#x accepted: %+v", i, bit, got)
			}
		}
	}
	r := beaconReceiver(t, testNow, buddyOf("alice", keysOf(s, pk)))
	if _, err := r.Accept(f[:len(f)-1]); !errors.Is(err, ErrMalformed) {
		t.Fatalf("truncated: %v", err)
	}
	if _, err := r.Accept(append(bytes.Clone(f), 0)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("extended: %v", err)
	}
	other := bytes.Clone(f)
	other[0] = VerKind(KindData)
	if _, err := r.Accept(other); !errors.Is(err, ErrNotBeacon) {
		t.Fatalf("DATA kind: %v", err)
	}
	if _, err := r.Accept(f); err != nil {
		t.Fatalf("after tampering: %v", err)
	}
}

// Bob keeps Alice's previous keys for the overlap after she rotates, and
// accepts beacons she sealed with them.
func TestBeaconPreviousKey(t *testing.T) {
	alice := fcIdentity(t, 1)
	oldPK, newPK := presenceKeyBytes(0x5A), presenceKeyBytes(0x6B)
	oldS, newS := beaconSender(t, alice, oldPK), beaconSender(t, alice, newPK)
	both := buddyOf("alice", keysOf(newS, newPK), keysOf(oldS, oldPK))
	r := beaconReceiver(t, testNow, both)
	if got, err := r.Accept(sealBeacon(t, oldS, presenceInner(testNow, 1, 0, 0, 0))); err != nil || got[0].ID != "alice" {
		t.Fatalf("previous key: %v", err)
	}
	if _, err := r.Accept(sealBeacon(t, newS, presenceInner(testNow.Add(time.Second), 2, 0, 0, 0))); err != nil {
		t.Fatalf("current key: %v", err)
	}
	// The previous presence key with the current beacon key is no pair.
	mixed := buddyOf("alice", BeaconKeys{Presence: oldPK, Verify: newS.VerifyKey()})
	if _, err := beaconReceiver(t, testNow, mixed).Accept(sealBeacon(t, oldS, presenceInner(testNow, 1, 0, 0, 0))); !errors.Is(err, ErrAuth) {
		t.Fatalf("mismatched pair: %v", err)
	}
	// After the overlap the previous key is gone from the table.
	r = beaconReceiver(t, testNow, buddyOf("alice", keysOf(newS, newPK)))
	if _, err := r.Accept(sealBeacon(t, oldS, presenceInner(testNow, 1, 0, 0, 0))); !errors.Is(err, ErrUnknownTag) {
		t.Fatalf("expired previous key: %v", err)
	}
}

func TestBeaconReplay(t *testing.T) {
	alice := fcIdentity(t, 1)
	pk := presenceKeyBytes(0x5A)
	s := beaconSender(t, alice, pk)
	r := beaconReceiver(t, testNow, buddyOf("alice", keysOf(s, pk)))
	first := sealBeacon(t, s, presenceInner(testNow, 1, 0, 0, 0))
	second := sealBeacon(t, s, presenceInner(testNow.Add(time.Minute), 2, 5, 0, 0))
	sameSecond := sealBeacon(t, s, presenceInner(testNow.Add(time.Minute), 3, 0, 0, 0))
	if _, err := r.Accept(first); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Accept(first); !errors.Is(err, ErrBeaconNotNewer) {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := r.Accept(second); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Accept(first); !errors.Is(err, ErrBeaconNotNewer) {
		t.Fatalf("older beacon: %v", err)
	}
	if _, err := r.Accept(sameSecond); !errors.Is(err, ErrBeaconNotNewer) {
		t.Fatalf("same timestamp: %v", err)
	}
}

// TestBeaconForgedByBuddy is the case the signature exists for (spec/wire.md
// §12.4): Mallory is Alice's buddy, so she holds Alice's presence key and can
// make frames that pass the AEAD. None of her forgeries may be accepted by
// Bob, and none may move Bob's newest timestamp for Alice.
func TestBeaconForgedByBuddy(t *testing.T) {
	alice, mallory := fcIdentity(t, 1), fcIdentity(t, 3)
	pk := presenceKeyBytes(0x5A)
	s := beaconSender(t, alice, pk)
	genuine := sealBeacon(t, s, presenceInner(testNow, 1, 0, 0, 0x0A0B0C0D))
	k, _ := NewPresenceKey(pk)
	h, _ := ParseBeaconHeader(genuine)
	pt, err := aeadFor(k.beaconKey(h.Tag, h.MsgID)).Open(nil, nonce(0), genuine[beaconHeaderLen:], genuine[:beaconHeaderLen])
	if err != nil {
		t.Fatal(err)
	}
	future := Timestamp(testNow.Add(9 * time.Minute))

	forgeries := map[string][]byte{}
	// Her own signer over Alice's presence key: a false node and a far
	// future timestamp, to lock Alice's real beacons out.
	ms := beaconSender(t, mallory, pk)
	forgeries["mallory's signer"] = sealBeacon(t, ms, Inner{Type: Presence, Time: future, Body: presenceBody(1, 0, 0, 0x66666666)})
	// Alice's genuine signature over an edited block.
	edited := bytes.Clone(pt)
	binary.LittleEndian.PutUint32(edited[1+len(presenceInner(testNow, 1, 0, 0, 0x0A0B0C0D).Marshal())-4:], 0x66666666)
	forgeries["edited node"] = sealBeaconPlaintext(k, h.Tag, edited).Frame
	// An edited timestamp.
	edited = bytes.Clone(pt)
	binary.BigEndian.PutUint32(edited[1+2:], future)
	forgeries["edited timestamp"] = sealBeaconPlaintext(k, h.Tag, edited).Frame
	// No signature at all.
	edited = bytes.Clone(pt)
	clear(edited[beaconBlockLen:])
	forgeries["zero signature"] = sealBeaconPlaintext(k, h.Tag, edited).Frame

	r := beaconReceiver(t, testNow, buddyOf("alice", keysOf(s, pk)))
	for name, f := range forgeries {
		if got, err := r.Accept(f); !errors.Is(err, ErrAuth) {
			t.Errorf("%s: accepted or wrong error: %v %+v", name, err, got)
		}
	}
	if _, err := r.Accept(genuine); err != nil {
		t.Fatalf("the genuine beacon after the forgeries: %v", err)
	}
}

// TestBeaconSignatureBindsTag is a mutation test of the signed message. The
// signature covers the presence tag, so it is bound to Alice's presence key.
// Mallory, a buddy, tells Bob in her own BUDDY_ACCEPT that Alice's beacon key
// is hers, then re-encrypts Alice's signed block under her own presence key,
// to pass Alice's presence off as hers. The real scheme refuses it; a mutant
// whose signature omits the tag would accept it.
func TestBeaconSignatureBindsTag(t *testing.T) {
	alice := fcIdentity(t, 1)
	alicePK, malloryPK := presenceKeyBytes(0x5A), presenceKeyBytes(0x77)
	s := beaconSender(t, alice, alicePK)
	in := presenceInner(testNow, 1, 0, 0, 0x0A0B0C0D)
	block := make([]byte, beaconBlockLen)
	block[0] = byte(len(in.Marshal()))
	copy(block[1:], in.Marshal())
	mk, _ := NewPresenceKey(malloryPK)
	mtag := mk.Tag(Day(testNow))
	r := beaconReceiver(t, testNow, buddyOf("mallory", BeaconKeys{Presence: malloryPK, Verify: s.VerifyKey()}))

	// Real scheme: Alice's signature names her own tag.
	real := append(bytes.Clone(block), ed25519.Sign(s.priv, beaconSigMessage(s.key.Tag(Day(testNow)), block))...)
	if _, err := r.Accept(sealBeaconPlaintext(mk, mtag, real).Frame); !errors.Is(err, ErrAuth) {
		t.Fatalf("re-wrapped beacon: %v", err)
	}
	// Mutant: the signature covers only the label and the block.
	mutantMsg := append([]byte(labelBeaconSig), block...)
	mutant := append(bytes.Clone(block), ed25519.Sign(s.priv, mutantMsg)...)
	f := sealBeaconPlaintext(mk, mtag, mutant).Frame
	h, _ := ParseBeaconHeader(f)
	c := r.Keys.LookupBeacon(h.Tag)[0]
	pt, err := aeadFor(c.Key.beaconKey(h.Tag, h.MsgID)).Open(nil, nonce(0), f[beaconHeaderLen:], f[:beaconHeaderLen])
	if err != nil || !ed25519.Verify(c.Verify[:], append([]byte(labelBeaconSig), pt[:beaconBlockLen]...), pt[beaconBlockLen:]) {
		t.Fatal("the mutant should have accepted the re-wrapped beacon; the test has no teeth")
	}
}

// TestBeaconHeaderBinding is a mutation test of the AEAD. Each header field
// is bound twice: into K_beacon (presence_tag, msg_id) and as associated data
// (the whole header). Either binding alone rejects an edited msg_id; a
// mutant with neither accepts it.
func TestBeaconHeaderBinding(t *testing.T) {
	k, _ := NewPresenceKey(presenceKeyBytes(0x5A))
	tag := k.Tag(Day(testNow))
	pt := bytes.Repeat([]byte{0xAB}, beaconPlainLen)
	id := k.beaconMsgID(pt)
	keyFor := func(bindKey bool, id MsgID) []byte {
		if bindKey {
			return k.beaconKey(tag, id)
		}
		return expand(k.Enc[:], labelBeaconMsg)
	}
	header := func(id MsgID) []byte {
		return append(append([]byte{VerKind(KindBeacon)}, tag[:]...), id[:]...)
	}
	for _, v := range []struct {
		bindKey, bindAD bool
		wantReject      bool
	}{{true, true, true}, {true, false, true}, {false, true, true}, {false, false, false}} {
		ad := func(id MsgID) []byte {
			if v.bindAD {
				return header(id)
			}
			return nil
		}
		ct := aeadFor(keyFor(v.bindKey, id)).Seal(nil, nonce(0), pt, ad(id))
		forged := id
		forged[0] ^= 1
		_, err := aeadFor(keyFor(v.bindKey, forged)).Open(nil, nonce(0), ct, ad(forged))
		if rejected := err != nil; rejected != v.wantReject {
			t.Errorf("key binding %v, AD binding %v: rejected = %v, want %v", v.bindKey, v.bindAD, rejected, v.wantReject)
		}
	}
}

// TestBeaconSealOnce checks the seal-once property for beacons (spec/wire.md
// §12.5) by brute force: no (K_beacon, nonce) ever encrypts two different
// (plaintext, header) pairs, over many beacons, keys, states and repeats. A
// mutant K_beacon without msg_id must fail the same check.
func TestBeaconSealOnce(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	alice := fcIdentity(t, 1)
	senders := []*BeaconSender{beaconSender(t, alice, presenceKeyBytes(1)), beaconSender(t, alice, presenceKeyBytes(2))}
	type use struct{ pt, ad string }
	real, mutant := map[string]use{}, map[string]use{}
	mutantReused := false
	for range 2000 {
		s := senders[rng.IntN(2)]
		at := testNow.Add(time.Duration(rng.IntN(3)) * 13 * time.Hour).Add(time.Duration(rng.IntN(3)) * time.Second)
		f := sealBeacon(t, s, presenceInner(at, uint32(1+rng.IntN(3)), uint32(rng.IntN(3)), 0, uint32(rng.IntN(2))))
		h, err := ParseBeaconHeader(f)
		if err != nil {
			t.Fatal(err)
		}
		key := s.key.beaconKey(h.Tag, h.MsgID)
		pt, err := aeadFor(key).Open(nil, nonce(0), f[beaconHeaderLen:], f[:beaconHeaderLen])
		if err != nil {
			t.Fatal(err)
		}
		u := use{string(pt), string(f[:beaconHeaderLen])}
		if prev, ok := real[string(key)]; ok && prev != u {
			t.Fatalf("(K_beacon, nonce) reused for different input:\n prev %x\n now  %x", prev.ad, u.ad)
		}
		real[string(key)] = u
		mk := string(expand(s.key.Enc[:], labelBeaconMsg+string(h.Tag[:])))
		if prev, ok := mutant[mk]; ok && prev != u {
			mutantReused = true
		}
		mutant[mk] = u
	}
	if !mutantReused {
		t.Fatal("a K_beacon without msg_id should reuse its key; the test has no teeth")
	}
}

// Two buddies can claim the same keys (Mallory copies Alice's presence and
// beacon keys into her own BUDDY_ACCEPT). The beacon is credited to both,
// so Mallory can't hide Alice's presence from Bob by shadowing her.
func TestBeaconSharedKeysCreditEach(t *testing.T) {
	alice := fcIdentity(t, 1)
	pk := presenceKeyBytes(0x5A)
	s := beaconSender(t, alice, pk)
	for _, order := range [][]BeaconBuddy{
		{buddyOf("mallory", keysOf(s, pk)), buddyOf("alice", keysOf(s, pk))},
		{buddyOf("alice", keysOf(s, pk)), buddyOf("mallory", keysOf(s, pk))},
	} {
		got, err := beaconReceiver(t, testNow, order...).Accept(sealBeacon(t, s, presenceInner(testNow, 1, 0, 0, 0)))
		if err != nil || len(got) != 2 {
			t.Fatalf("%v, %d beacons", err, len(got))
		}
		ids := map[any]bool{got[0].ID: true, got[1].ID: true}
		if !ids["alice"] || !ids["mallory"] {
			t.Fatalf("credited to %v", ids)
		}
	}
}

// Padding and the length byte are authenticated plaintext, and must be
// exactly as specified.
func TestBeaconBlockRules(t *testing.T) {
	alice := fcIdentity(t, 1)
	pk := presenceKeyBytes(0x5A)
	s := beaconSender(t, alice, pk)
	in := presenceInner(testNow, 1, 0, 0, 0).Marshal()
	signed := func(block []byte) []byte {
		tag := s.key.Tag(Day(testNow))
		pt := append(bytes.Clone(block), ed25519.Sign(s.priv, beaconSigMessage(tag, block))...)
		return sealBeaconPlaintext(s.key, tag, pt).Frame
	}
	mk := func(n int, inner []byte, pad byte) []byte {
		b := make([]byte, beaconBlockLen)
		b[0] = byte(n)
		copy(b[1:], inner)
		if pad != 0 {
			b[beaconBlockLen-1] = pad
		}
		return b
	}
	im := Inner{Type: IM, Time: Timestamp(testNow), Body: []byte("hi")}.Marshal()
	seq := Inner{Type: Presence, Time: Timestamp(testNow), Seq: 1, Body: presenceBody(1, 0, 0, 0)}.Marshal()
	for name, c := range map[string]struct {
		block []byte
		want  error
	}{
		"nonzero padding":  {mk(len(in), in, 1), ErrAuth},
		"length too big":   {mk(BeaconMaxInner+1, in, 0), ErrAuth},
		"length too small": {mk(3, in, 0), ErrAuth}, // the rest of the inner is nonzero "padding"
		"empty inner":      {mk(0, nil, 0), ErrMalformed},
		"IM in a beacon":   {mk(len(im), im, 0), ErrMalformed},
		"seq in a beacon":  {mk(len(seq), seq, 0), ErrMalformed},
		"the right block":  {mk(len(in), in, 0), nil},
		// A length that takes in a zero byte of padding gives a body ending
		// in 0x00. The frame layer can't tell; internal/body rejects it.
		"length takes pad": {mk(len(in)+1, in, 0), nil},
	} {
		_, err := beaconReceiver(t, testNow, buddyOf("alice", keysOf(s, pk))).Accept(signed(c.block))
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestBeaconTable(t *testing.T) {
	alice, bob := fcIdentity(t, 1), fcIdentity(t, 2)
	a1, a2, b1 := presenceKeyBytes(1), presenceKeyBytes(2), presenceKeyBytes(3)
	sa1, sa2, sb1 := beaconSender(t, alice, a1), beaconSender(t, alice, a2), beaconSender(t, bob, b1)
	tab, err := NewBeaconTable(testNow, []BeaconBuddy{
		buddyOf("alice", keysOf(sa2, a2), keysOf(sa1, a1)),
		buddyOf("bob", keysOf(sb1, b1)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if tab.Len() != 3*3 || tab.Day() != Day(testNow) {
		t.Fatalf("%d tags, day %d", tab.Len(), tab.Day())
	}
	for d := Day(testNow) - 1; d <= Day(testNow)+1; d++ {
		c := tab.LookupBeacon(sa1.key.Tag(d))
		if len(c) != 1 || c[0].ID != "alice" || c[0].Day != d || c[0].Verify != sa1.VerifyKey() {
			t.Fatalf("day %d: %+v", d, c)
		}
	}
	// Day 0 has no day before it.
	if tab, _ := NewBeaconTable(Epoch, []BeaconBuddy{buddyOf("bob", keysOf(sb1, b1))}); tab.Len() != 2 {
		t.Fatalf("day 0: %d tags", tab.Len())
	}
	for name, k := range map[string]BeaconKeys{
		"short presence key": {Presence: a1[:31], Verify: sa1.VerifyKey()},
		"no beacon key":      {Presence: a1},
		"small-order key":    {Presence: a1, Verify: identity.PublicKey{1}},
	} {
		if _, err := NewBeaconTable(testNow, []BeaconBuddy{buddyOf("x", k)}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// FuzzBeaconAccept feeds arbitrary bytes, and mutations of real beacons, to
// Bob. Nothing may panic, and anything accepted must be exactly what Alice
// sealed.
func FuzzBeaconAccept(f *testing.F) {
	alice := fcIdentity(f, 1)
	pk := presenceKeyBytes(0x5A)
	s := beaconSender(f, alice, pk)
	sealed := map[string]bool{}
	for _, in := range []Inner{
		presenceInner(testNow, 1, 0, 0, 0x0A0B0C0D),
		presenceInner(testNow.Add(time.Second), 3, 0, 0, 0),
		presenceInner(testNow.Add(2*time.Second), 2, 525_600, 0xFFFFFFFF, 0xFFFFFFFF),
	} {
		f.Add(sealBeacon(f, s, in))
		sealed[string(in.Marshal())] = true
	}
	f.Add([]byte{VerKind(KindBeacon)})
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := beaconReceiver(t, testNow, buddyOf("alice", keysOf(s, pk))).Accept(b)
		if err != nil {
			return
		}
		for _, bc := range got {
			if bc.ID != "alice" || !sealed[string(bc.Inner.Marshal())] {
				t.Fatalf("accepted a beacon Alice never sealed: %+v", bc)
			}
		}
	})
}
