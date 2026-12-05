// Package daemon is the core of openaimd (design §3): it owns a data
// directory, unlocks the identity, and keeps buddies, conversations and
// presence. Frontends reach it through the local gRPC API (internal/api);
// this package knows nothing about gRPC.
//
// With Config.Network set, Open also brings up the IP transport and the
// router, rendezvous and presence on it (network.go), or radio-only the
// router and presence on the radio alone; without it the node
// runs offline: sent messages are sealed and queued in the store, and
// inbound frames enter through HandleFrame.
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/handle"
	"github.com/aghman/openaim/internal/identity"
	"github.com/aghman/openaim/internal/keystore"
	"github.com/aghman/openaim/internal/presence"
	"github.com/aghman/openaim/internal/router"
	"github.com/aghman/openaim/internal/store"
	pb "github.com/aghman/openaim/internal/wirepb"
)

// Config says how to open a node.
type Config struct {
	DataDir string
	// Keystore must name the keystore Init used, or be KeystoreModeDefault or
	// KeystoreModeAuto to accept the recorded one; a different one fails with
	// ErrKeystoreMismatch.
	Keystore KeystoreMode
	// Passphrase unlocks a file keystore. If it is empty, PassphraseFunc is
	// asked instead, and only when the identity uses the file keystore.
	Passphrase     []byte
	PassphraseFunc func() ([]byte, error)
	// KeystoreParams are the Argon2id costs for files the daemon writes
	// (backups, and the keystore file when it is re-sealed); zero means
	// keystore.DefaultParams.
	KeystoreParams keystore.Params
	// NoKeystoreUpgrade keeps a keystore file sealed under weaker Argon2id
	// costs than KeystoreParams as it is. By default Open re-seals it under
	// the stronger costs (spec/backup.md §3.2); the OS keychain is never
	// touched.
	NoKeystoreUpgrade bool
	Logger            *slog.Logger // nil discards
	// Now is the node's clock, used for timestamps and the handle re-check
	// schedule; nil means time.Now.
	Now func() time.Time

	// HandleRegistry is the default registry domain: handles one label
	// under it show as just that label (spec/handle.md §8). "" shortens
	// nothing.
	HandleRegistry string
	// DoHResolvers are the DNS-over-HTTPS resolvers for handle lookups (at
	// least two https URLs); nil means handle.DefaultResolvers.
	DoHResolvers []string
	// HandleVerifier, if set, is used instead of one built from
	// DoHResolvers. Tests point it at local servers.
	HandleVerifier *handle.Verifier
	// HandleCheckConcurrency bounds simultaneous handle re-checks; zero
	// means DefaultHandleCheckConcurrency.
	HandleCheckConcurrency int
	// DisableHandleLoop turns off the background re-check loop, for
	// callers (tests) that call RecheckDueHandles themselves.
	DisableHandleLoop bool

	// DisplayName is the name our buddy requests and accepts offer
	// (at most 64 bytes, no control characters). Buddies see it as our
	// unverified claim.
	DisplayName string
	// FrameSink is where outbound frames go: the transports. nil keeps
	// them queued until SetFrameSink attaches one.
	FrameSink FrameSink
	// Reach, if set, gives our current reachability (REACH) for requests
	// and accepts. The transports provide it; nil falls back to a REACH
	// built from ContactHint.
	Reach func() *pb.Reach
	// ContactHint, if set, gives the contact hint for our invite links: a
	// relay-circuit or mailbox address (internal/invite), never our own IP
	// address. Typically the current relay reservation.
	ContactHint func() string
	// FirstContactRate and FirstContactBurst set the per-transport token
	// bucket for incoming first-contact frames (frames per second, and the
	// burst); zero means DefaultFirstContactRate and
	// DefaultFirstContactBurst.
	FirstContactRate  float64
	FirstContactBurst int
	// MaxPendingRequests bounds how many requests (pending_in buddies) may
	// wait for an answer; requests from further new keys are dropped. Zero
	// means DefaultMaxPendingRequests.
	MaxPendingRequests int

	// Network, if set, runs the transports (network.go): the IP transport,
	// unless NetworkOptions.NoIP, and the radio, if NetworkOptions.Radio.
	// It is then the FrameSink, and gives Reach and ContactHint unless
	// those are set.
	Network *NetworkOptions
}

// Node is a running daemon's state. Its methods are safe for concurrent use.
type Node struct {
	cfg     Config
	paths   Paths
	log     *slog.Logger
	now     func() time.Time
	lock    *Lock
	store   *store.Store
	id      *identity.Identity
	started time.Time
	events  *bus
	keyring *router.Keyring
	recv    *frame.Receiver
	fcRecv  *frame.FirstContactReceiver
	limiter *tokenBuckets
	fcStats fcCounters
	met     *nodeMetrics

	sinkMu sync.Mutex
	sinkV  FrameSink

	net *netState // nil when offline; set once in Open
	bcn *beacons  // mesh presence beacons (beacons.go); set once in Open

	mu          sync.Mutex // guards pairs, presence and recoveryKey
	pairs       map[identity.PublicKey]*identity.Pair
	presence    Presence
	recoveryKey *identity.PublicKey // public only; nil if none (recovery.go)

	// writeMu serializes read-modify-write operations on the store and
	// their events, so events go out in the order the changes were made.
	writeMu sync.Mutex

	// Handles (handles.go).
	verifier   *handle.Verifier
	registry   string
	checkSlots int
	sweepMu    sync.Mutex    // one re-check sweep at a time
	wake       chan struct{} // nudges the re-check loop
	stopLoop   context.CancelFunc
	loopDone   chan struct{}
}

// Open takes the data directory's lock, opens the database and unlocks the
// identity. It fails with ErrLocked if another daemon has the directory,
// ErrNotInitialized if there is no identity yet, ErrIdentityMismatch if the
// keystore and the database disagree, ErrKeystoreMismatch if cfg.Keystore
// names a different keystore than Init used, and keystore.ErrWrongPassphrase
// for a wrong passphrase.
func Open(ctx context.Context, cfg Config) (_ *Node, err error) {
	p := PathsFor(cfg.DataDir)
	if err := prepareDir(p.Dir); err != nil {
		return nil, err
	}
	n := &Node{cfg: cfg, paths: p, log: cfg.Logger, now: cfg.Now, pairs: map[identity.PublicKey]*identity.Pair{}}
	if n.log == nil {
		n.log = slog.New(slog.DiscardHandler)
	}
	if n.now == nil {
		n.now = time.Now
	}
	if err := checkLabel("display name", cfg.DisplayName); err != nil {
		return nil, err
	}
	n.sinkV = cfg.FrameSink
	n.limiter = newTokenBuckets(cfg.FirstContactRate, cfg.FirstContactBurst)
	if err := n.setupHandles(cfg); err != nil {
		return nil, err
	}
	if n.lock, err = AcquireLock(p.Lock); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			n.Close()
		}
	}()
	if n.store, err = store.Open(ctx, p.DB); err != nil {
		return nil, err
	}
	kind, err := recordedKeystore(ctx, n.store)
	if err != nil {
		return nil, err
	}
	if err := checkKeystoreMode(cfg.Keystore, kind); err != nil {
		return nil, err
	}
	ks, err := newKeystore(kind, p, cfg.Passphrase, cfg.PassphraseFunc, cfg.KeystoreParams)
	if err != nil {
		return nil, err
	}
	seed, err := ks.Load()
	if errors.Is(err, keystore.ErrNoKey) {
		return nil, ErrNotInitialized
	} else if err != nil {
		return nil, err
	}
	if n.id, err = identity.FromSeed(seed); err != nil {
		return nil, err
	}
	pub := n.id.Public()
	switch have, err := n.store.Meta(ctx, metaIdentity); {
	case errors.Is(err, store.ErrNotFound):
		// Init was interrupted after saving the keystore (see Init).
		n.log.Warn("database had no identity; adopting the keystore's", "key_id", pub.KeyID())
		if err := n.store.SetMeta(ctx, metaIdentity, pub[:]); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	case string(have) != string(pub[:]):
		return nil, ErrIdentityMismatch
	}
	if fk, ok := ks.(*keystore.FileKeystore); ok && !cfg.NoKeystoreUpgrade {
		n.upgradeKeystore(fk)
	}

	n.started = n.now()
	n.met = newNodeMetrics(n)
	n.bcn = newBeacons(n)
	n.events = newBus(n.now)
	n.keyring = router.NewKeyring()
	n.keyring.Now = n.now
	dedup := n.store.Dedup()
	dedup.OnError = func(err error) { n.log.Error("dedup store failed; dropping fragment", "err", err) }
	n.recv = &frame.Receiver{Keys: n.keyring, Dedup: dedup, Now: n.now}
	// First contacts share the dedup table; their entries are keyed by a
	// separately labelled tag (spec/wire.md §11.5).
	n.fcRecv = &frame.FirstContactReceiver{Me: n.id, Dedup: dedup, Now: n.now}
	if err := n.loadPresence(ctx); err != nil {
		return nil, err
	}
	if err := n.loadRecoveryKey(ctx); err != nil {
		return nil, err
	}
	buddies, err := n.store.Buddies(ctx)
	if err != nil {
		return nil, err
	}
	for _, b := range buddies {
		if err := n.trackBuddy(b); err != nil {
			n.log.Warn("skipping buddy with unusable key", "buddy", b.Key.KeyID(), "err", err)
		}
	}
	n.log.Info("identity unlocked", "key_id", pub.KeyID(), "buddies", len(buddies), "data_dir", p.Dir)
	// A buddy who held our presence key left, but the daemon stopped before
	// the rotation was stored. Rotate now; the router sends the
	// BUDDY_ACCEPTs once the network starts.
	if due, err := n.store.PresenceRotationDue(ctx); err != nil {
		return nil, err
	} else if due {
		n.log.Warn("finishing an interrupted presence key rotation")
		if _, err := n.rotatePresenceLocked(ctx); err != nil {
			return nil, err
		}
	}
	if cfg.Network != nil {
		if err := n.startNetwork(ctx, *cfg.Network); err != nil {
			return nil, fmt.Errorf("daemon: network: %w", err)
		}
		if cfg.FrameSink == nil {
			n.sinkV = n.net
		}
	}
	if !cfg.DisableHandleLoop {
		n.startHandleLoop()
	}
	return n, nil
}

// Close stops handle re-checks and the network (presence signs off first),
// ends event subscriptions, closes the database and releases the data
// directory.
func (n *Node) Close() error {
	n.stopHandleLoop()
	n.bcn.close() // a sign-off beacon, while the mesh is still attached
	if n.net != nil {
		n.SetFrameSink(nil)
		n.net.close()
	}
	if n.events != nil {
		n.events.close()
	}
	var err error
	if n.store != nil {
		err = n.store.Close()
	}
	if lerr := n.lock.Release(); err == nil {
		err = lerr
	}
	return err
}

// Paths are the node's data directory files.
func (n *Node) Paths() Paths { return n.paths }

// Identity is our public identity key.
func (n *Node) Identity() identity.PublicKey { return n.id.Public() }

// Started is when the node was opened.
func (n *Node) Started() time.Time { return n.started }

// Now is the node's clock.
func (n *Node) Now() time.Time { return n.now() }

// Subscribe starts receiving events. Close the subscription when done.
func (n *Node) Subscribe() *Subscription { return n.events.subscribe() }

// pair returns (and caches) the pairwise keys with a buddy.
func (n *Node) pair(k identity.PublicKey) (*identity.Pair, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if p, ok := n.pairs[k]; ok {
		return p, nil
	}
	p, err := n.id.Pair(k)
	if err != nil {
		return nil, err
	}
	n.pairs[k] = p
	return p, nil
}

// trackBuddy puts a buddy's inbound key in the keyring, so its frames are
// recognized: buddies we asked (pending_out, for their BUDDY_ACCEPT) and
// accepted ones. Blocked buddies are left out, so their frames are dropped
// as unknown before any processing (design §7.5), and so are pending_in
// ones: nothing of theirs is processed until we accept.
func (n *Node) trackBuddy(b store.Buddy) error {
	if b.State == store.Blocked || b.State == store.PendingIn {
		n.keyring.Remove(b.Key)
		n.bcn.keysChanged()
		return nil
	}
	p, err := n.pair(b.Key)
	if err != nil {
		return err
	}
	n.keyring.Set(b.Key, frame.NewConvKey(p.Recv))
	n.bcn.keysChanged()
	return nil
}

func (n *Node) untrackBuddy(k identity.PublicKey) {
	n.keyring.Remove(k)
	n.bcn.keysChanged()
	n.mu.Lock()
	delete(n.pairs, k)
	n.mu.Unlock()
}

// Status is a snapshot for GetStatus.
type Status struct {
	Identity       identity.PublicKey
	Started        time.Time
	Buddies        map[store.BuddyState]int
	TotalBuddies   int
	QueuedMessages int
	Presence       Presence
	// HandleWarnings counts buddies whose handle status is moved or
	// unverified.
	HandleWarnings int
	// DisplayName is the name our buddy requests and accepts offer
	// (Config.DisplayName), or empty.
	DisplayName string
}

// Status reports counts and our presence.
func (n *Node) Status(ctx context.Context) (Status, error) {
	s := Status{Identity: n.Identity(), Started: n.started, Buddies: map[store.BuddyState]int{}, Presence: n.Presence(),
		DisplayName: n.cfg.DisplayName}
	buddies, err := n.store.Buddies(ctx)
	if err != nil {
		return s, err
	}
	checks, err := n.store.HandleChecks(ctx)
	if err != nil {
		return s, err
	}
	for _, b := range buddies {
		s.Buddies[b.State]++
		if c, ok := checks[b.ID]; ok && b.Handle != "" && (c.Status == store.HandleMoved || c.Status == store.HandleUnverified) {
			s.HandleWarnings++
		}
	}
	s.TotalBuddies = len(buddies)
	s.QueuedMessages, err = n.store.CountOutgoing(ctx, store.Queued)
	return s, err
}

func (n *Node) backupParams() keystore.Params {
	if n.cfg.KeystoreParams == (keystore.Params{}) {
		return keystore.DefaultParams
	}
	return n.cfg.KeystoreParams
}

// RecoveryPhrase is the identity's 24-word recovery phrase.
func (n *Node) RecoveryPhrase() string { return n.id.Phrase() }

// PresenceState is our availability.
type PresenceState int

const (
	Online PresenceState = iota + 1
	Away
	Offline // signed off
)

// Presence is our state and away message.
type Presence struct {
	State PresenceState `json:"state"`
	Away  string        `json:"away,omitempty"`
	// SavedAway is the away message last set with SetPresence, kept apart
	// from the current state as AIM did: coming back keeps it, and going
	// away with PresenceOptions.UseSavedAway reuses it. Auto-away doesn't
	// change it.
	SavedAway string    `json:"saved_away,omitempty"`
	Since     time.Time `json:"since"`
}

const metaPresence = "presence"

func (n *Node) loadPresence(ctx context.Context) error {
	n.presence = Presence{State: Online, Since: n.now()}
	b, err := n.store.Meta(ctx, metaPresence)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	var p Presence
	if err := json.Unmarshal(b, &p); err != nil || p.State < Online || p.State > Offline {
		n.log.Warn("ignoring unreadable saved presence", "err", err)
		return nil
	}
	if p.SavedAway == "" && p.State == Away {
		p.SavedAway = p.Away // saved before SavedAway existed
	}
	n.presence = p
	return nil
}

// Presence is our current presence.
func (n *Node) Presence() Presence {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.presence
}

// PresenceOptions are the arguments of SetPresenceWith.
type PresenceOptions struct {
	State PresenceState
	Away  string
	// UseSavedAway, with State Away and no Away text, goes away with the
	// saved away message (Presence.SavedAway). Ignored otherwise.
	UseSavedAway bool
}

// SetPresence changes our presence and away message and saves them. With a
// network, buddies with a session up are told at once.
func (n *Node) SetPresence(ctx context.Context, state PresenceState, away string) (Presence, error) {
	return n.SetPresenceWith(ctx, PresenceOptions{State: state, Away: away})
}

// SetPresenceWith is SetPresence with options. Going away with a message
// saves it as Presence.SavedAway; nothing else changes the saved message.
func (n *Node) SetPresenceWith(ctx context.Context, o PresenceOptions) (Presence, error) {
	state, away := o.State, o.Away
	if state < Online || state > Offline {
		return Presence{}, fmt.Errorf("%w: presence state %d", ErrInvalid, state)
	}
	if err := checkAwayMessage(away); err != nil {
		return Presence{}, err
	}
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	n.mu.Lock()
	p := n.presence
	old := p
	if p.State != state {
		p.Since = n.now()
	}
	if state == Away {
		if away == "" && o.UseSavedAway {
			away = p.SavedAway
		}
		if away != "" {
			p.SavedAway = away
		}
	}
	p.State, p.Away = state, away
	n.presence = p
	n.mu.Unlock()

	b, err := json.Marshal(p)
	if err != nil {
		return p, err
	}
	if err := n.store.SetMeta(ctx, metaPresence, b); err != nil {
		return p, err
	}
	if n.net != nil {
		if err := n.net.pres.Set(presence.State(state), away); err != nil {
			n.log.Warn("telling buddies our presence", "err", err)
		}
	}
	if old.State != p.State || old.Away != p.Away {
		n.bcn.ownChanged()
	}
	n.events.publish(Event{Kind: EventPresenceChanged, Presence: &p})
	return p, nil
}
