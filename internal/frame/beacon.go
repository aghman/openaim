package frame

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/aghman/openaim/internal/identity"
)

// BEACON frames (spec/wire.md §12, design §6.2, §8.6) carry a user's presence
// to all of their buddies at once: one small mesh frame, encrypted under the
// user's presence key, which every accepted buddy holds. Because that key is
// shared, the AEAD alone would let any buddy forge a beacon from the user to
// the others. So the plaintext also carries an Ed25519 signature by the
// user's beacon key: a key derived from the identity seed and the presence
// key, whose public half goes to buddies only inside BUDDY_ACCEPT. Buddies
// can verify beacons but not make them, and since the beacon key is never
// published or signed by the identity key, a beacon proves nothing to anyone
// else (spec/wire.md §12.4).

// Labels (spec/wire.md §2).
const (
	labelBeaconTag = "openaim/v1/beacon/tag"
	labelBeaconSIV = "openaim/v1/beacon/siv"
	labelBeaconMsg = "openaim/v1/beacon/msg"
	labelBeaconSig = "openaim/v1/beacon/sig"
	labelBeaconKey = "openaim/v1/beacon/key"
)

const (
	// BeaconLen is the length of every BEACON frame. It is fixed, so the
	// length says nothing about the presence inside.
	BeaconLen       = 128
	beaconHeaderLen = 1 + 8 + 8 // ver_kind | presence_tag | msg_id
	beaconSigLen    = ed25519.SignatureSize
	beaconPlainLen  = BeaconLen - beaconHeaderLen - tagLen // 95
	beaconBlockLen  = beaconPlainLen - beaconSigLen        // 31: inner_len | inner | zero padding
	// BeaconMaxInner is the longest inner payload a beacon carries.
	BeaconMaxInner = beaconBlockLen - 1 // 30
)

// Errors specific to beacons.
var (
	ErrNotBeacon = errors.New("frame: not a BEACON frame")
	// ErrBeaconNotNewer: the beacon authenticated, but it is no newer than
	// the newest one already accepted from that buddy. Replays and
	// duplicates end here.
	ErrBeaconNotNewer = errors.New("frame: beacon not newer than the last accepted")
)

// PresenceTag identifies a user's beacons for one day to their buddies only.
type PresenceTag [8]byte

func (t PresenceTag) String() string { return hex.EncodeToString(t[:]) }

// PresenceKey is the key material derived from a user's 32-byte presence
// key (design §5.1).
type PresenceKey struct {
	Enc [32]byte // K_presence
	SIV [32]byte // Expand(K_presence, "openaim/v1/beacon/siv")
}

// NewPresenceKey derives the beacon keys from a 32-byte presence key.
func NewPresenceKey(k []byte) (PresenceKey, error) {
	var pk PresenceKey
	if len(k) != 32 {
		return pk, fmt.Errorf("frame: presence key of %d bytes", len(k))
	}
	copy(pk.Enc[:], k)
	copy(pk.SIV[:], expand(k, labelBeaconSIV))
	return pk, nil
}

// Tag is the presence tag for a day: HMAC(K_presence, "openaim/v1/beacon/tag"
// ‖ day_be32)[:8].
func (k PresenceKey) Tag(day uint32) PresenceTag {
	m := hmac.New(sha256.New, k.Enc[:])
	m.Write([]byte(labelBeaconTag))
	var d [4]byte
	binary.BigEndian.PutUint32(d[:], day)
	m.Write(d[:])
	var t PresenceTag
	copy(t[:], m.Sum(nil))
	return t
}

// beaconMsgID is HMAC(SIV, plaintext)[:8].
func (k PresenceKey) beaconMsgID(pt []byte) MsgID {
	m := hmac.New(sha256.New, k.SIV[:])
	m.Write(pt)
	var id MsgID
	copy(id[:], m.Sum(nil))
	return id
}

// beaconKey is K_beacon = Expand(K_presence, "openaim/v1/beacon/msg" ‖
// presence_tag ‖ msg_id).
func (k PresenceKey) beaconKey(tag PresenceTag, id MsgID) []byte {
	info := make([]byte, 0, len(labelBeaconMsg)+16)
	info = append(info, labelBeaconMsg...)
	info = append(info, tag[:]...)
	info = append(info, id[:]...)
	return expand(k.Enc[:], string(info))
}

// beaconSeed is the beacon signing seed: HKDF(ikm = identity seed, salt =
// K_presence, info = "openaim/v1/beacon/key").
func beaconSeed(idSeed, presence []byte) []byte {
	return hkdfKey(idSeed, presence, labelBeaconKey)
}

// beaconSigMessage is what the beacon key signs: "openaim/v1/beacon/sig" ‖
// ver_kind ‖ presence_tag ‖ block.
func beaconSigMessage(tag PresenceTag, block []byte) []byte {
	m := make([]byte, 0, len(labelBeaconSig)+1+8+len(block))
	m = append(m, labelBeaconSig...)
	m = append(m, VerKind(KindBeacon))
	m = append(m, tag[:]...)
	return append(m, block...)
}

// checkBeaconInner applies the inner-payload rules for beacons (spec/wire.md
// §12.3): a PRESENCE payload with seq 0 and no flag but clock-unsynced.
func checkBeaconInner(in Inner) error {
	switch {
	case in.Type != Presence:
		return fmt.Errorf("%w: beacon carries %v", ErrMalformed, in.Type)
	case in.Seq != 0:
		return fmt.Errorf("%w: beacon seq %d", ErrMalformed, in.Seq)
	case in.Flags&^FlagClockUnsynced != 0:
		return fmt.Errorf("%w: beacon flags %#x", ErrMalformed, uint8(in.Flags))
	}
	return nil
}

// BeaconSender seals our beacons. It holds our presence key and the beacon
// signing key derived from it and our identity seed.
type BeaconSender struct {
	key  PresenceKey
	priv ed25519.PrivateKey
	pub  identity.PublicKey
}

// NewBeaconSender makes a sender for identity id and our current 32-byte
// presence key. A new presence key needs a new sender: the beacon key
// changes with it.
func NewBeaconSender(id *identity.Identity, presenceKey []byte) (*BeaconSender, error) {
	k, err := NewPresenceKey(presenceKey)
	if err != nil {
		return nil, err
	}
	priv := ed25519.NewKeyFromSeed(beaconSeed(id.Seed(), presenceKey))
	s := &BeaconSender{key: k, priv: priv}
	copy(s.pub[:], priv.Public().(ed25519.PublicKey))
	return s, nil
}

// BeaconKey is the public beacon key for identity id and presence key k:
// what BUDDY_ACCEPT carries as beacon_key next to k (spec/wire.md §12.4).
func BeaconKey(id *identity.Identity, presenceKey []byte) (identity.PublicKey, error) {
	s, err := NewBeaconSender(id, presenceKey)
	if err != nil {
		return identity.PublicKey{}, err
	}
	return s.pub, nil
}

// VerifyKey is the public beacon key, which buddies verify our beacons with.
func (s *BeaconSender) VerifyKey() identity.PublicKey { return s.pub }

// SealedBeacon is one sealed beacon.
type SealedBeacon struct {
	Tag   PresenceTag
	MsgID MsgID
	Frame []byte // BeaconLen bytes
}

// Seal makes a beacon from an inner payload (Inner.Marshal output): a
// PRESENCE body, seq 0, no flag but clock-unsynced, at most BeaconMaxInner
// bytes. The presence tag is for the day of the payload's timestamp.
//
// Sealing is deterministic. Beacons aren't persisted or retried: each new
// beacon has a new timestamp, which the caller keeps strictly increasing
// (spec/wire.md §12.5).
func (s *BeaconSender) Seal(inner []byte) (*SealedBeacon, error) {
	in, err := ParseInner(inner)
	if err != nil {
		return nil, err
	}
	if err := checkBeaconInner(in); err != nil {
		return nil, err
	}
	if len(inner) > BeaconMaxInner {
		return nil, fmt.Errorf("%w: %d bytes, a beacon carries %d", ErrTooLarge, len(inner), BeaconMaxInner)
	}
	tag := s.key.Tag(Day(TimeOf(in.Time)))
	block := make([]byte, beaconBlockLen, beaconPlainLen)
	block[0] = byte(len(inner))
	copy(block[1:], inner)
	pt := append(block, ed25519.Sign(s.priv, beaconSigMessage(tag, block))...)
	return sealBeaconPlaintext(s.key, tag, pt), nil
}

// sealBeaconPlaintext encrypts a 95-byte plaintext (block ‖ signature) under
// tag. Tests call it directly to build forgeries.
func sealBeaconPlaintext(k PresenceKey, tag PresenceTag, pt []byte) *SealedBeacon {
	id := k.beaconMsgID(pt)
	f := make([]byte, beaconHeaderLen, BeaconLen)
	f[0] = VerKind(KindBeacon)
	copy(f[1:9], tag[:])
	copy(f[9:17], id[:])
	f = aeadFor(k.beaconKey(tag, id)).Seal(f, nonce(0), pt, f[:beaconHeaderLen])
	return &SealedBeacon{Tag: tag, MsgID: id, Frame: f}
}

// BeaconHeader is the cleartext, authenticated part of a BEACON frame.
type BeaconHeader struct {
	Tag   PresenceTag
	MsgID MsgID
}

// ParseBeaconHeader reads and checks a BEACON frame's header without any
// crypto: version, kind and the fixed length.
func ParseBeaconHeader(b []byte) (BeaconHeader, error) {
	var h BeaconHeader
	if len(b) == 0 {
		return h, fmt.Errorf("%w: empty frame", ErrMalformed)
	}
	if v := b[0] >> 5; v != Version {
		return h, fmt.Errorf("%w: version %d", ErrMalformed, v)
	}
	if k := Kind(b[0] & 0x1F); k != KindBeacon {
		return h, fmt.Errorf("%w: kind %d", ErrNotBeacon, k)
	}
	if len(b) != BeaconLen {
		return h, fmt.Errorf("%w: beacon of %d bytes", ErrMalformed, len(b))
	}
	copy(h.Tag[:], b[1:9])
	copy(h.MsgID[:], b[9:17])
	return h, nil
}

// BeaconKeys are one presence key of a buddy's and the beacon key that came
// with it in the same BUDDY_ACCEPT.
type BeaconKeys struct {
	Presence []byte             // 32 bytes
	Verify   identity.PublicKey // beacon_key
}

// BeaconBuddy is a buddy whose beacons we accept, with their current keys
// first and then, while its overlap lasts, the previous ones (store.Peer's
// PresenceKeys order).
type BeaconBuddy struct {
	ID   any // the caller's handle for the buddy; must be comparable
	Keys []BeaconKeys
}

// BeaconCandidate is one (buddy, keys, day) that a presence tag may belong
// to.
type BeaconCandidate struct {
	ID     any
	Key    PresenceKey
	Verify identity.PublicKey
	Day    uint32
}

// BeaconKeyring maps a presence tag to the candidates that use it. Normally
// there is one; a collision, or two buddies holding the same keys, yields
// more, and each is tried.
type BeaconKeyring interface {
	LookupBeacon(PresenceTag) []BeaconCandidate
}

// BeaconTable is the receiver's tag table (spec/wire.md §12.6): every
// buddy's tags under each of their keys for the day before, the day of and
// the day after its own day. It is fixed once built; rebuild it when Day
// changes or a buddy's keys do.
type BeaconTable struct {
	day uint32
	m   map[PresenceTag][]BeaconCandidate
}

// NewBeaconTable builds the table for the receiver's clock now. It rejects a
// presence key that isn't 32 bytes, or a beacon key that fails
// spec/wire.md §4.2.
func NewBeaconTable(now time.Time, buddies []BeaconBuddy) (*BeaconTable, error) {
	t := &BeaconTable{day: Day(now), m: map[PresenceTag][]BeaconCandidate{}}
	first := t.day
	if first > 0 {
		first--
	}
	for _, b := range buddies {
		for _, k := range b.Keys {
			pk, err := NewPresenceKey(k.Presence)
			if err != nil {
				return nil, err
			}
			if _, err := identity.ParsePublicKey(k.Verify[:]); err != nil {
				return nil, fmt.Errorf("frame: beacon key: %w", err)
			}
			for d := first; d <= t.day+1; d++ {
				tag := pk.Tag(d)
				t.m[tag] = append(t.m[tag], BeaconCandidate{ID: b.ID, Key: pk, Verify: k.Verify, Day: d})
			}
		}
	}
	return t, nil
}

// Day is the receiver day the table was built for.
func (t *BeaconTable) Day() uint32 { return t.day }

// Len is the number of tags in the table.
func (t *BeaconTable) Len() int { return len(t.m) }

// LookupBeacon implements BeaconKeyring.
func (t *BeaconTable) LookupBeacon(tag PresenceTag) []BeaconCandidate { return t.m[tag] }

// OpenBeacon authenticates a beacon frame, whose header h was parsed from
// it, for one candidate. It opens the AEAD, checks the block's length byte
// and zero padding, verifies the signature under the candidate's beacon key,
// and then checks the inner payload and that its timestamp falls on the
// candidate's day. Every failure up to and including the signature is
// ErrAuth. It doesn't check the acceptance window or touch any state.
func OpenBeacon(c BeaconCandidate, h BeaconHeader, b []byte) (Inner, error) {
	var in Inner
	if len(b) != BeaconLen {
		return in, fmt.Errorf("%w: beacon of %d bytes", ErrMalformed, len(b))
	}
	pt, err := aeadFor(c.Key.beaconKey(h.Tag, h.MsgID)).Open(nil, nonce(0), b[beaconHeaderLen:], b[:beaconHeaderLen])
	if err != nil {
		return in, ErrAuth
	}
	block, sig := pt[:beaconBlockLen], pt[beaconBlockLen:]
	n := int(block[0])
	if n > BeaconMaxInner {
		return in, ErrAuth
	}
	for _, z := range block[1+n:] {
		if z != 0 {
			return in, ErrAuth
		}
	}
	if !ed25519.Verify(c.Verify[:], beaconSigMessage(h.Tag, block), sig) {
		return in, ErrAuth
	}
	if in, err = ParseInner(block[1 : 1+n]); err != nil {
		return in, err
	}
	if err := checkBeaconInner(in); err != nil {
		return in, err
	}
	if d := Day(TimeOf(in.Time)); d != c.Day {
		return in, fmt.Errorf("%w: beacon for day %d under day %d's tag", ErrMalformed, d, c.Day)
	}
	return in, nil
}

// BeaconNewest remembers, per buddy, the timestamp of the newest beacon
// accepted. The daemon persists it; tests and tools use MemBeaconNewest.
type BeaconNewest interface {
	// Advance records ts for buddy id if it is greater than the one held,
	// or none is held, and reports whether it was. It must be atomic.
	Advance(id any, ts uint32) bool
}

// MemBeaconNewest is an in-memory BeaconNewest.
type MemBeaconNewest struct {
	mu sync.Mutex
	m  map[any]uint32
}

func (n *MemBeaconNewest) Advance(id any, ts uint32) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if old, ok := n.m[id]; ok && ts <= old {
		return false
	}
	if n.m == nil {
		n.m = map[any]uint32{}
	}
	n.m[id] = ts
	return true
}

// Beacon is an authenticated, in-window beacon newer than any accepted
// before from its buddy.
type Beacon struct {
	ID    any // the BeaconBuddy's ID
	Tag   PresenceTag
	MsgID MsgID
	// Inner is a PRESENCE payload. Its body hasn't been validated: the
	// caller does that with internal/body before using it.
	Inner Inner
}

// BeaconReceiver authenticates incoming BEACON frames. It is safe for
// concurrent use if its Keys and Newest are.
//
// Order of checks (spec/wire.md §12.6): header syntax, tag lookup, and for
// each candidate the AEAD, the signature, the inner payload and its day,
// then the acceptance window. Only then is Newest touched.
type BeaconReceiver struct {
	Keys   BeaconKeyring
	Newest BeaconNewest
	Now    func() time.Time // defaults to time.Now
}

// Accept processes one frame. It returns one Beacon per buddy the frame is
// credited to, normally one. Errors mean nothing was accepted:
// ErrMalformed/ErrNotBeacon (syntax, or an authenticated payload that breaks
// the rules), ErrUnknownTag, ErrAuth, ErrStale, ErrBeaconNotNewer.
func (r *BeaconReceiver) Accept(b []byte) ([]Beacon, error) {
	h, err := ParseBeaconHeader(b)
	if err != nil {
		return nil, err
	}
	cands := r.Keys.LookupBeacon(h.Tag)
	if len(cands) == 0 {
		return nil, ErrUnknownTag
	}
	now := time.Now()
	if r.Now != nil {
		now = r.Now()
	}
	// Errors rank by how far the frame got, and the furthest is returned.
	var out []Beacon
	worst, rank := error(ErrAuth), 0
	note := func(e error, rk int) {
		if rk > rank {
			worst, rank = e, rk
		}
	}
	credited := map[any]bool{}
	for _, c := range cands {
		if credited[c.ID] {
			continue
		}
		in, err := OpenBeacon(c, h, b)
		if errors.Is(err, ErrAuth) {
			continue
		}
		if err != nil {
			note(err, 1)
			continue
		}
		if err := checkWindow(in.Time, now); err != nil {
			note(err, 2)
			continue
		}
		credited[c.ID] = true
		if !r.Newest.Advance(c.ID, in.Time) {
			note(ErrBeaconNotNewer, 3)
			continue
		}
		out = append(out, Beacon{ID: c.ID, Tag: h.Tag, MsgID: h.MsgID, Inner: in})
	}
	if len(out) == 0 {
		return nil, worst
	}
	return out, nil
}
