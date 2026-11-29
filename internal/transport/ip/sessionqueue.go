package ip

import (
	"container/list"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"golang.org/x/time/rate"
)

// fairQueue is the inbound frame queue Sessions shares between peers. It
// holds at most limit frames in all, and at most share frames of any one
// peer (share ≤ 0: no per-peer bound), so a peer flooding within its rate
// limit can fill only its own share. Frames leave round-robin across peers,
// FIFO within a peer. A frame stays counted, against the total and its
// peer's share, until done is called for it: the dispatcher calls done once
// the consumer has taken the frame.
type fairQueue struct {
	limit, share int
	ready        chan struct{} // capacity 1: something was pushed

	mu    sync.Mutex
	total int
	peers map[peer.ID]*peerQueue
	ring  []peer.ID // peers with frames waiting, in service order
}

type peerQueue struct {
	frames []InboundFrame
	held   int // frames waiting or being handed over
}

func newFairQueue(limit, share int) *fairQueue {
	return &fairQueue{limit: limit, share: share, ready: make(chan struct{}, 1), peers: map[peer.ID]*peerQueue{}}
}

// push queues f. It returns false if the queue is full; overShare is true
// when the reason is that f.Peer already holds its whole share.
func (q *fairQueue) push(f InboundFrame) (ok, overShare bool) {
	q.mu.Lock()
	pq := q.peers[f.Peer]
	switch {
	case q.share > 0 && pq != nil && pq.held >= q.share:
		q.mu.Unlock()
		return false, true
	case q.total >= q.limit:
		q.mu.Unlock()
		return false, false
	}
	if pq == nil {
		pq = &peerQueue{}
		q.peers[f.Peer] = pq
	}
	if len(pq.frames) == 0 {
		q.ring = append(q.ring, f.Peer)
	}
	pq.frames = append(pq.frames, f)
	pq.held++
	q.total++
	q.mu.Unlock()
	notify(q.ready)
	return true, false
}

// pop takes the next frame, round-robin across peers. The frame stays
// counted until done(f.Peer).
func (q *fairQueue) pop() (InboundFrame, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.ring) == 0 {
		return InboundFrame{}, false
	}
	p := q.ring[0]
	q.ring = q.ring[1:]
	pq := q.peers[p]
	f := pq.frames[0]
	pq.frames[0] = InboundFrame{}
	pq.frames = pq.frames[1:]
	if len(pq.frames) > 0 {
		q.ring = append(q.ring, p)
	} else {
		pq.frames = nil // let the backing array go
	}
	if len(q.ring) == 0 {
		q.ring = nil
	}
	return f, true
}

// done releases a frame of p's that pop returned.
func (q *fairQueue) done(p peer.ID) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.total--
	if pq := q.peers[p]; pq != nil {
		if pq.held--; pq.held == 0 {
			delete(q.peers, p)
		}
	}
}

// len returns how many frames are counted.
func (q *fairQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.total
}

// peerState is what Sessions knows about a peer beyond its streams: its
// rate limiters and counters. It outlives the session by PeerMemory (see
// peerMemory), so a peer that reconnects resumes its limiter state instead
// of getting a fresh burst.
type peerState struct {
	frames *rate.Limiter // nil: unlimited
	bytes  *rate.Limiter

	inFrames, inBytes, queueDrops, badFrames, evicted, rateLimited atomic.Uint64
}

// peerMemory remembers the peerState of forgotten sessions for ttl, at most
// max of them (least recently forgotten go first). It is not safe for
// concurrent use; Sessions guards it with its mu.
type peerMemory struct {
	ttl time.Duration
	max int
	now func() time.Time
	ll  *list.List // of *memEntry, most recently forgotten first
	m   map[peer.ID]*list.Element
}

type memEntry struct {
	id  peer.ID
	st  *peerState
	exp time.Time
}

func newPeerMemory(ttl time.Duration, size int, now func() time.Time) *peerMemory {
	return &peerMemory{ttl: ttl, max: size, now: now, ll: list.New(), m: map[peer.ID]*list.Element{}}
}

// put remembers st for id.
func (pm *peerMemory) put(id peer.ID, st *peerState) {
	if pm.ttl <= 0 || pm.max <= 0 {
		return
	}
	now := pm.now()
	if e := pm.m[id]; e != nil {
		pm.ll.Remove(e)
	}
	pm.m[id] = pm.ll.PushFront(&memEntry{id: id, st: st, exp: now.Add(pm.ttl)})
	// Entries expire in the order they were put: the oldest are at the back.
	for e := pm.ll.Back(); e != nil && (pm.ll.Len() > pm.max || !now.Before(e.Value.(*memEntry).exp)); e = pm.ll.Back() {
		pm.ll.Remove(e)
		delete(pm.m, e.Value.(*memEntry).id)
	}
}

// take returns and forgets id's remembered state, or nil.
func (pm *peerMemory) take(id peer.ID) *peerState {
	e := pm.m[id]
	if e == nil {
		return nil
	}
	pm.ll.Remove(e)
	delete(pm.m, id)
	me := e.Value.(*memEntry)
	if !pm.now().Before(me.exp) {
		return nil
	}
	return me.st
}

func (pm *peerMemory) len() int { return pm.ll.Len() }
