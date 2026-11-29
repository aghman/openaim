package ip

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/event"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// addrChanges records AddrChange notifications, and HostChanges in the same
// sequence, to check their order.
type addrChanges struct {
	mu  sync.Mutex
	acs []AddrChange
	seq []uint64 // generation of each notification, HostChange or AddrChange
}

func (c *addrChanges) addr(ac AddrChange) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.acs = append(c.acs, ac)
	c.seq = append(c.seq, ac.Generation)
}

func (c *addrChanges) host(hc HostChange) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq = append(c.seq, hc.Generation)
}

func (c *addrChanges) get() []AddrChange {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.acs)
}

func (c *addrChanges) last() (AddrChange, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.acs) == 0 {
		return AddrChange{}, false
	}
	return c.acs[len(c.acs)-1], true
}

func hasCircuit(addrs []ma.Multiaddr) bool {
	return slices.ContainsFunc(addrs, func(a ma.Multiaddr) bool {
		_, err := a.ValueForProtocol(ma.P_CIRCUIT)
		return err == nil
	})
}

// A new listen address of the current host is pushed to SubscribeAddrs
// subscribers; an address event that changes nothing is not.
func TestNodeAddrChangeOnNewAddress(t *testing.T) {
	n := newTestNode(t, NodeOptions{Interval: -1, Grace: -1})
	var cs addrChanges
	n.SubscribeAddrs(cs.addr)

	// An EvtLocalAddressesUpdated that leaves the addresses as they were
	// is not reported.
	if em, err := n.Host().EventBus().Emitter(new(event.EvtLocalAddressesUpdated)); err == nil {
		if err := em.Emit(event.EvtLocalAddressesUpdated{}); err != nil {
			t.Fatal(err)
		}
		em.Close()
		time.Sleep(200 * time.Millisecond)
		if got := cs.get(); len(got) != 0 {
			t.Fatalf("unchanged addresses reported: %v", got)
		}
	}

	before := n.Addrs()
	if err := n.Host().Network().Listen(ma.StringCast("/ip4/127.0.0.1/tcp/0")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		ac, ok := cs.last()
		return ok && len(ac.Addrs) > len(before)
	})
	ac, _ := cs.last()
	if ac.Generation != 1 || ac.ID != n.ID() {
		t.Errorf("change for generation %d peer %s, want 1 %s", ac.Generation, ac.ID, n.ID())
	}
	if !slices.EqualFunc(ac.Addrs, n.Addrs(), ma.Multiaddr.Equal) {
		t.Errorf("change addrs %v, node addrs %v", ac.Addrs, n.Addrs())
	}
	if ac.AddrInfo().ID != n.ID() {
		t.Error("AddrInfo lost the peer ID")
	}

	// A rotation is a HostChange, not an AddrChange.
	got := len(cs.get())
	rotate(t, n)
	time.Sleep(200 * time.Millisecond)
	for _, ac := range cs.get()[got:] {
		if ac.Generation == 2 && !slices.EqualFunc(ac.Addrs, n.Addrs(), ma.Multiaddr.Equal) {
			t.Errorf("stale AddrChange after the rotation: %v", ac)
		}
		if ac.Generation < 2 {
			t.Errorf("AddrChange for retired generation %d after the rotation", ac.Generation)
		}
	}
}

// A relay reservation that succeeds only after the host became current, and
// one that is lost, are pushed to subscribers; a rotation's own
// reservation comes with its HostChange, and nothing about an older host
// follows a newer host's HostChange.
func TestNodeAddrChangeOnLateReservation(t *testing.T) {
	r := newTestHost(t) // no relay service yet: the first attempt fails
	relayInfo := peer.AddrInfo{ID: r.ID(), Addrs: r.Addrs()[:1]}
	n := newTestNode(t, NodeOptions{
		Interval: -1,
		Grace:    -1,
		Relays:   []peer.AddrInfo{relayInfo},
	})
	if hasCircuit(n.Addrs()) {
		t.Fatal("circuit address without a relay service")
	}
	var cs addrChanges
	n.SubscribeAddrs(cs.addr)
	n.Subscribe(cs.host)

	rl, err := StartRelay(r, RelayOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// KeepReservation retries after 5 s.
	waitFor(t, func() bool {
		ac, ok := cs.last()
		return ok && hasCircuit(ac.Addrs)
	})
	ac, _ := cs.last()
	if ac.Generation != 1 || !slices.EqualFunc(ac.Addrs, n.Addrs(), ma.Multiaddr.Equal) {
		t.Errorf("late reservation: change %v, node addrs %v", ac, n.Addrs())
	}

	// The next host reserves before it becomes current: its HostChange
	// carries the circuit and no AddrChange is needed for it.
	before := len(cs.get())
	rotate(t, n)
	if c := n.Current(); !hasCircuit(c.Addrs) {
		t.Fatalf("rotation's HostChange lacks the circuit: %v", c.Addrs)
	}
	time.Sleep(200 * time.Millisecond)
	if got := cs.get()[before:]; len(got) != 0 {
		t.Errorf("AddrChanges for a rotation: %v", got)
	}

	// Losing the reservation drops the circuit.
	rl.Close()
	r.Network().ClosePeer(n.ID())
	waitFor(t, func() bool {
		ac, ok := cs.last()
		return ok && ac.Generation == 2 && !hasCircuit(ac.Addrs)
	})

	cs.mu.Lock()
	seq := slices.Clone(cs.seq)
	cs.mu.Unlock()
	if !slices.IsSorted(seq) {
		t.Errorf("notifications out of generation order: %v", seq)
	}
}

// Cancelling an address subscription stops it.
func TestNodeSubscribeAddrsCancel(t *testing.T) {
	n := newTestNode(t, NodeOptions{Interval: -1})
	var cs addrChanges
	cancel := n.SubscribeAddrs(cs.addr)
	cancel()
	var other addrChanges
	n.SubscribeAddrs(other.addr)
	if err := n.Host().Network().Listen(ma.StringCast("/ip4/127.0.0.1/tcp/0")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { _, ok := other.last(); return ok })
	if got := cs.get(); len(got) != 0 {
		t.Errorf("cancelled subscriber called: %v", got)
	}
}
