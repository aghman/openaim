package daemon

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/libp2p/go-libp2p/core/routing"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"

	"github.com/aghman/openaim/internal/frame"
	"github.com/aghman/openaim/internal/metrics"
	"github.com/aghman/openaim/internal/presence"
	"github.com/aghman/openaim/internal/rendezvous"
	"github.com/aghman/openaim/internal/router"
	"github.com/aghman/openaim/internal/transport/ip"
)

// Metrics (design §9) are local only: the node owns the registry, the API
// reads it (GetMetrics), and openaimd serves it in the Prometheus format
// only behind an explicit flag. Counters the packages keep themselves
// (sessions, router, presence, first contacts) are read at snapshot time,
// not counted twice. Labels are fixed enums only: never a key, a peer ID,
// a handle or anything from a message.
//
// See docs/metrics.md for the list.

// Bucket bounds.
var (
	// ackLatencyBuckets are seconds from the first send to the full ACK.
	ackLatencyBuckets = []float64{0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300}
	// ackAttemptBuckets are sends per fully acked message.
	ackAttemptBuckets = []float64{1, 2, 3, 5, 10}
)

// nodeMetrics are the node's own counters: the inbound frame path, handle
// re-checks and key-change warnings.
type nodeMetrics struct {
	reg *metrics.Registry

	framesIn, aead, unknownTag, replays, dedup, malformed, delivered metrics.CounterVec

	handleChecks, handleWarnings metrics.CounterVec
	keyChanges                   metrics.Counter
	presenceRotations            metrics.Counter

	// Mesh presence beacons (beacons.go).
	beaconsIn, beaconsSent metrics.CounterVec
}

func newNodeMetrics(n *Node) *nodeMetrics {
	r := metrics.New()
	m := &nodeMetrics{reg: r}
	kt := []metrics.Label{metrics.Kind, metrics.Transport}
	m.framesIn = r.CounterVec("openaim_frames_received_total",
		"Inbound frames handed to the frame layer, by frame kind and transport.", kt...)
	m.aead = r.CounterVec("openaim_frames_aead_failures_total",
		"Inbound frames that failed authentication (AEAD): forged, corrupted or not for us.", kt...)
	m.unknownTag = r.CounterVec("openaim_frames_unknown_tag_total",
		"Inbound DATA frames whose conversation tag matches no buddy.", kt...)
	m.replays = r.CounterVec("openaim_frames_replay_rejects_total",
		"Authenticated frames dropped for a timestamp outside the acceptance window.", kt...)
	m.dedup = r.CounterVec("openaim_frames_dedup_hits_total",
		"Authenticated fragments seen before (replays and duplicate paths).", kt...)
	m.malformed = r.CounterVec("openaim_frames_malformed_total",
		"Inbound frames dropped as malformed (header, msg_id or inner payload).", kt...)
	m.delivered = r.CounterVec("openaim_messages_reassembled_total",
		"Complete, authenticated, in-window messages.", kt...)

	m.handleChecks = r.CounterVec("openaim_handle_checks_total",
		"Handle re-checks by result.", metrics.Result("verified", "moved", "unverified", "unreachable"))
	m.handleWarnings = r.CounterVec("openaim_handle_warnings_total",
		"Handle warnings shown to the user: the handle moved to another key, or stopped verifying.",
		metrics.Result("moved", "unverified"))
	m.keyChanges = r.Counter("openaim_key_change_warnings_total",
		"Key-change warnings: a handle now names another key, or a buddy sent a recovery key other than the pinned one.")
	m.presenceRotations = r.Counter("openaim_presence_key_rotations_total",
		"Presence key rotations (after a buddy was removed or blocked), each sending the new key to every accepted buddy.")

	m.beaconsIn = r.CounterVec("openaim_beacons_received_total",
		"Inbound BEACON frames by result: accepted, or why they were dropped (unknown_tag: none of our buddies' "+
			"tags; auth: failed AEAD or signature; replay: not newer than the last accepted; stale: outside the "+
			"window; malformed; ignored: the buddy is no longer accepted; error: a local failure).",
		metrics.Result("accepted", "unknown_tag", "auth", "replay", "stale", "malformed", "ignored", "error"))
	m.beaconsSent = r.CounterVec("openaim_beacons_sent_total",
		"Our BEACON frames handed to the mesh, by result.", metrics.Result("ok", "error"))

	fc := func(name, help string, get func(FirstContactStats) uint64) {
		r.CounterFunc(name, help, func() uint64 { return get(n.FirstContactStats()) })
	}
	fc("openaim_first_contact_frames_total", "First-contact frames handed in.", func(s FirstContactStats) uint64 { return s.Frames })
	fc("openaim_first_contact_rate_limited_total", "First-contact frames dropped by the per-transport rate limit.",
		func(s FirstContactStats) uint64 { return s.RateLimited })
	fc("openaim_first_contact_dropped_total", "First-contact frames dropped: malformed, not for us, forged or stale.",
		func(s FirstContactStats) uint64 { return s.Dropped })
	fc("openaim_first_contact_duplicates_total", "Duplicate first-contact fragments.", func(s FirstContactStats) uint64 { return s.Duplicates })
	fc("openaim_first_contact_requests_total", "Buddy requests from new requesters.", func(s FirstContactStats) uint64 { return s.Requests })
	fc("openaim_first_contact_merged_total", "Repeat buddy requests merged into one.", func(s FirstContactStats) uint64 { return s.Merged })
	fc("openaim_first_contact_blocked_total", "Buddy requests from blocked keys, dropped.", func(s FirstContactStats) uint64 { return s.Blocked })
	fc("openaim_first_contact_wrong_type_total", "Complete first contacts that weren't BUDDY_REQUEST.",
		func(s FirstContactStats) uint64 { return s.WrongType })
	fc("openaim_first_contact_overflow_total", "Requests from new keys dropped because too many wait.",
		func(s FirstContactStats) uint64 { return s.Overflow })
	fc("openaim_first_contact_data_requests_total", "BUDDY_REQUEST bodies found in DATA frames (always dropped).",
		func(s FirstContactStats) uint64 { return s.DataRequests })
	r.GaugeFunc("openaim_uptime_seconds", "Seconds since the daemon opened its data directory.",
		func() float64 { return n.now().Sub(n.started).Seconds() })
	return m
}

// frameKindLabel is the kind label of a frame, from its first byte.
func frameKindLabel(b []byte) string {
	if len(b) == 0 || b[0]>>5 != frame.Version {
		return metrics.Other
	}
	switch frame.Kind(b[0] & 0x1F) {
	case frame.KindData:
		return "data"
	case frame.KindDataIP:
		return "data_ip"
	case frame.KindFirstContact:
		return "first_contact"
	case frame.KindFirstContactIP:
		return "first_contact_ip"
	}
	return metrics.Other
}

// transportLabel is the transport label of a transport name: "" (frames
// handed in locally, HandleFrame) is "local"; names outside the enum are
// recorded as "other" by the registry.
func transportLabel(t string) string {
	if t == "" {
		return "local"
	}
	return t
}

// accepted records what the frame layer made of one frame (Receiver or
// FirstContactReceiver Accept).
func (m *nodeMetrics) accepted(kind, transport string, st frame.Status, err error) {
	tr := transportLabel(transport)
	switch {
	case err == nil && st == frame.Duplicate:
		m.dedup.With(kind, tr).Inc()
	case err == nil && st == frame.Delivered:
		m.delivered.With(kind, tr).Inc()
	case err == nil:
	case errors.Is(err, frame.ErrAuth):
		m.aead.With(kind, tr).Inc()
	case errors.Is(err, frame.ErrUnknownTag):
		m.unknownTag.With(kind, tr).Inc()
	case errors.Is(err, frame.ErrStale):
		m.replays.With(kind, tr).Inc()
	default:
		m.malformed.With(kind, tr).Inc()
	}
}

// Metrics is a snapshot of every metric.
func (n *Node) Metrics() metrics.Snapshot { return n.met.reg.Snapshot() }

// ---- the network's metrics

// netMetrics are counted by the network: deliveries and ACKs by route,
// sessions and relay resets, hole punching, rotations, reservations, DHT
// and rendezvous results.
type netMetrics struct {
	acks, deliveryFailed metrics.CounterVec
	ackLatency, ackAttm  metrics.SummaryVec
	routerEventDrops     metrics.Counter

	sessionUps   metrics.CounterVec
	relayResets  metrics.Counter
	holePunches  metrics.CounterVec
	rotations    metrics.Counter
	rotationErrs metrics.Counter
	reservations metrics.CounterVec

	dhtPuts, dhtGets, publishes, lookups metrics.CounterVec
}

func newNetMetrics(r *metrics.Registry) *netMetrics {
	ok := metrics.Result("ok", "error")
	found := metrics.Result("ok", "not_found", "error")
	return &netMetrics{
		acks: r.CounterVec("openaim_acks_total",
			"Outgoing messages fully acked, by the route their latest send took.", metrics.Route),
		deliveryFailed: r.CounterVec("openaim_delivery_failures_total",
			"Outgoing messages given up on, by the route their latest send took (none if never sent).", metrics.Route),
		ackLatency: r.SummaryVec("openaim_ack_latency_seconds",
			"Seconds from a message's first send to its full ACK, by the route its latest send took.",
			ackLatencyBuckets, metrics.Route),
		ackAttm: r.SummaryVec("openaim_ack_attempts",
			"Sends per fully acked message (1 = no retry).", ackAttemptBuckets, metrics.Route),
		routerEventDrops: r.Counter("openaim_router_event_drops_total",
			"Delivery events dropped because the daemon fell behind."),
		sessionUps: r.CounterVec("openaim_ip_session_ups_total",
			"/openaim/msg/1 sessions coming up or changing path, by route.", metrics.Route),
		relayResets: r.Counter("openaim_ip_relay_resets_total",
			"Relayed sessions that went down (relay resets and limits)."),
		holePunches: r.CounterVec("openaim_ip_hole_punches_total",
			"DCUtR hole punches finished, by result.", ok),
		rotations: r.Counter("openaim_ip_rotations_total",
			"Network key rotations (new peer IDs) since start."),
		rotationErrs: r.Counter("openaim_ip_rotation_failures_total",
			"Network key rotations that failed."),
		reservations: r.CounterVec("openaim_relay_reservations_total",
			"Relay reservation attempts, by result.", ok),
		dhtPuts: r.CounterVec("openaim_dht_puts_total", "DHT record puts, by result.", ok),
		dhtGets: r.CounterVec("openaim_dht_gets_total", "DHT record gets, by result.", found),
		publishes: r.CounterVec("openaim_rendezvous_publishes_total",
			"Rendezvous records published, by result.", ok),
		lookups: r.CounterVec("openaim_rendezvous_lookups_total",
			"Rendezvous lookups of buddies, by result.", found),
	}
}

func okLabel(err error) string {
	if err != nil {
		return "error"
	}
	return "ok"
}

func foundLabel(err error, notFound error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, notFound):
		return "not_found"
	}
	return "error"
}

// routerEvent records a delivery event: a full ACK (with its latency from
// the first send, both kept in the store, so messages resumed after a
// restart count too), or giving up. The route label is the route the
// message's latest send took (Event.Route); route, the route now, is asked
// only when the router doesn't know (a transport that can't tell, a message
// sent before the store kept it).
func (m *netMetrics) routerEvent(e router.Event, now time.Time, route func() string) {
	label := func() string {
		if e.Route != "" {
			return e.Route
		}
		return route()
	}
	switch e.State {
	case router.Acked:
		r := label()
		m.acks.With(r).Inc()
		m.ackAttm.With(r).Observe(float64(max(e.Attempts, 1)))
		if !e.FirstSent.IsZero() {
			m.ackLatency.With(r).Observe(max(now.Sub(e.FirstSent), 0).Seconds())
		}
	case router.Failed:
		if e.Attempts == 0 {
			m.deliveryFailed.With("none").Inc() // never sent: no route
			return
		}
		m.deliveryFailed.With(label()).Inc()
	}
}

// Trace implements holepunch.EventTracer.
func (m *netMetrics) Trace(e *holepunch.Event) {
	if end, ok := e.Evt.(*holepunch.EndHolePunchEvt); ok {
		if end.Success {
			m.holePunches.With("ok").Inc()
		} else {
			m.holePunches.With("error").Inc()
		}
	}
}

// routeLabel is how buddy id is reached now: over a relay circuit or
// directly, by the session with the route's peer if one is up, else by the
// route's addresses; "none" without a route (always, radio-only).
func (s *netState) routeLabel(id int64) string {
	r, ok := s.rch.IPRoute(id, s.n.now())
	if !ok || !s.ip() {
		return "none"
	}
	if ps, ok := s.sess.Peer(r.Peer); ok && ps.Up {
		if ps.Relayed {
			return "relay"
		}
		return "direct"
	}
	if len(r.Addrs) == 0 {
		return "none"
	}
	for _, a := range r.Addrs {
		if !isCircuitAddr(a) {
			return "direct"
		}
	}
	return "relay"
}

// registerNetMetrics adds the gauges and the counters the network's
// packages keep themselves, read at snapshot time: the router's and
// presence's, and the IP transport's unless radio-only.
func (s *netState) registerNetMetrics(r *metrics.Registry) {
	if s.ip() {
		s.registerIPMetrics(r)
	}
	rs := func(name, help string, get func(st router.Stats) uint64) {
		r.CounterFunc(name, help, func() uint64 { return get(s.rt.Stats()) })
	}
	rs("openaim_router_sends_total", "Message sends by the router.", func(st router.Stats) uint64 { return st.Sends })
	rs("openaim_router_send_failures_total", "Router sends that failed.", func(st router.Stats) uint64 { return st.SendFailures })
	rs("openaim_router_frames_sent_total", "Frames sent by the router.", func(st router.Stats) uint64 { return st.FramesSent })
	rs("openaim_router_retries_total", "Messages sent again for want of an ACK.", func(st router.Stats) uint64 { return st.Retries })
	rs("openaim_router_failed_total", "Messages given up on.", func(st router.Stats) uint64 { return st.Failed })
	rs("openaim_router_acks_sent_total", "ACK messages sent.", func(st router.Stats) uint64 { return st.AcksSent })
	rs("openaim_router_ack_send_failures_total", "ACK messages that failed to send.",
		func(st router.Stats) uint64 { return st.AckSendFailures })
	rs("openaim_router_ack_no_route_total", "ACK messages with no route to send them on.",
		func(st router.Stats) uint64 { return st.AckNoRoute })
	rs("openaim_router_ack_entries_sent_total", "ACK entries sent.", func(st router.Stats) uint64 { return st.AckEntriesSent })
	rs("openaim_router_ack_entries_dropped_total", "ACK entries dropped before sending.",
		func(st router.Stats) uint64 { return st.AckEntriesDropped })
	rs("openaim_router_ack_entries_received_total", "ACK entries received.", func(st router.Stats) uint64 { return st.AckEntriesIn })
	rs("openaim_router_unknown_acks_total", "ACK entries for messages we never sent.",
		func(st router.Stats) uint64 { return st.UnknownAcks })
	rs("openaim_router_bad_acks_total", "Malformed ACK entries.", func(st router.Stats) uint64 { return st.BadAcks })

	ps := func(name, help string, get func(st presence.Stats) uint64) {
		r.CounterFunc(name, help, func() uint64 { return get(s.pres.Stats()) })
	}
	ps("openaim_presence_sent_total", "PRESENCE messages sent.", func(st presence.Stats) uint64 { return st.Sent })
	ps("openaim_presence_send_failures_total", "PRESENCE sends that failed.", func(st presence.Stats) uint64 { return st.SendFailures })
	ps("openaim_presence_received_total", "PRESENCE messages applied.", func(st presence.Stats) uint64 { return st.Received })
	ps("openaim_presence_stale_total", "PRESENCE messages older than one applied.", func(st presence.Stats) uint64 { return st.Stale })
	ps("openaim_presence_not_accepted_total", "Presence inputs for buddies outside the accepted set.",
		func(st presence.Stats) uint64 { return st.NotAccepted })
	ps("openaim_presence_event_drops_total", "Presence events dropped because the daemon fell behind.",
		func(st presence.Stats) uint64 { return st.EventsDropped })
	ps("openaim_presence_heartbeats_total", "Presence heartbeats sent.", func(st presence.Stats) uint64 { return st.Heartbeats })
	ps("openaim_presence_broadcasts_total", "Presence changes broadcast to buddies.", func(st presence.Stats) uint64 { return st.Broadcasts })

	r.GaugeFunc("openaim_buddies_online", "Buddies shown online or away.", func() float64 {
		n := 0
		for _, b := range s.pres.Buddies() {
			if b.State != presence.Offline {
				n++
			}
		}
		return float64(n)
	})
}

// registerIPMetrics adds the IP transport's: sessions, the network key,
// the DHT and relay reservations.
func (s *netState) registerIPMetrics(r *metrics.Registry) {
	ss := func(name, help string, get func(st ip.SessionStats) uint64) {
		r.CounterFunc(name, help, func() uint64 { return get(s.sess.Stats()) })
	}
	ss("openaim_ip_frames_in_total", "Frames received on /openaim/msg/1.", func(st ip.SessionStats) uint64 { return st.InFrames })
	ss("openaim_ip_bytes_in_total", "Frame bytes received on /openaim/msg/1.", func(st ip.SessionStats) uint64 { return st.InBytes })
	ss("openaim_ip_frames_out_total", "Frames sent on /openaim/msg/1.", func(st ip.SessionStats) uint64 { return st.OutFrames })
	ss("openaim_ip_bytes_out_total", "Frame bytes sent on /openaim/msg/1.", func(st ip.SessionStats) uint64 { return st.OutBytes })
	ss("openaim_ip_bad_frames_total", "Oversize or empty frames; each reset its stream.", func(st ip.SessionStats) uint64 { return st.BadFrames })
	ss("openaim_ip_streams_evicted_total", "Inbound streams reset by the per-peer or the global inbound stream limit.",
		func(st ip.SessionStats) uint64 { return st.StreamsEvicted })
	ss("openaim_ip_global_evictions_total", "Inbound streams reset by the global inbound stream limit (part of streams_evicted).",
		func(st ip.SessionStats) uint64 { return st.GlobalEvictions })
	ss("openaim_ip_rate_limited_total", "Frames after which a peer's stream was throttled.",
		func(st ip.SessionStats) uint64 { return st.RateLimited })
	ss("openaim_ip_idle_closes_total", "Streams closed for idleness.", func(st ip.SessionStats) uint64 { return st.IdleCloses })
	ss("openaim_ip_queue_drops_total", "Inbound frames dropped because the queue was full or their peer held its whole share of it.",
		func(st ip.SessionStats) uint64 { return st.QueueDrops })
	ss("openaim_ip_share_drops_total", "Inbound frames dropped because their peer held its whole share of the queue (part of queue_drops).",
		func(st ip.SessionStats) uint64 { return st.ShareDrops })
	ss("openaim_ip_event_drops_total", "Session events dropped because the daemon fell behind.",
		func(st ip.SessionStats) uint64 { return st.EventDrops })
	ss("openaim_ip_migrations_total", "Relayed streams replaced by direct ones.", func(st ip.SessionStats) uint64 { return st.Migrations })
	ss("openaim_ip_disconnects_total", "Connections closed under a session.", func(st ip.SessionStats) uint64 { return st.Disconnects })
	ss("openaim_ip_sends_total", "Session sends.", func(st ip.SessionStats) uint64 { return st.Sends })
	ss("openaim_ip_send_failures_total", "Session sends that failed.", func(st ip.SessionStats) uint64 { return st.SendFailures })
	ss("openaim_ip_write_errors_total", "Failed stream writes (retried).", func(st ip.SessionStats) uint64 { return st.WriteErrors })
	ss("openaim_ip_streams_opened_total", "Outbound streams opened.", func(st ip.SessionStats) uint64 { return st.StreamsOpened })
	ss("openaim_ip_stream_open_failures_total", "Outbound stream opens that failed.",
		func(st ip.SessionStats) uint64 { return st.OpenFailures })

	r.GaugeFunc("openaim_ip_generation", "Generation of the current network key (1 at start, +1 per rotation).",
		func() float64 { return float64(s.node.Generation()) })
	r.GaugeFunc("openaim_ip_sessions_up", "/openaim/msg/1 sessions with a stream open.", func() float64 {
		up := 0
		for _, p := range s.sess.Peers() {
			if p.Up {
				up++
			}
		}
		return float64(up)
	})
	sg := func(name, help string, get func(st ip.SessionStats) int) {
		r.GaugeFunc(name, help, func() float64 { return float64(get(s.sess.Stats())) })
	}
	sg("openaim_ip_inbound_streams", "Inbound /openaim/msg/1 streams open.", func(st ip.SessionStats) int { return st.InboundStreams })
	sg("openaim_ip_inbound_queued", "Inbound frames waiting for the daemon.", func(st ip.SessionStats) int { return st.Queued })
	sg("openaim_ip_remembered_peers", "Peers whose session counters are remembered after their session was forgotten.",
		func(st ip.SessionStats) int { return st.RememberedPeers })
	r.GaugeFunc("openaim_dht_routing_table_peers", "Peers in the current DHT routing table.", func() float64 {
		if kd, err := s.dht.Instance(); err == nil {
			return float64(kd.RoutingTable().Size())
		}
		return 0
	})
	r.GaugeFunc("openaim_relay_reservations_active", "Relays holding an unexpired reservation for the current peer ID.",
		func() float64 {
			now := time.Now() // reservation expiries are wall-clock times
			s.mu.Lock()
			defer s.mu.Unlock()
			n := 0
			for _, e := range s.resv {
				if e.Err == nil && e.Reservation != nil && e.Reservation.Expiration.After(now) {
					n++
				}
			}
			return float64(n)
		})
}

// countingDHT counts the rendezvous puts and gets that go to the DHT.
type countingDHT struct {
	putter rendezvous.Putter
	getter rendezvous.Getter
	m      *netMetrics
}

func (c countingDHT) PutRendezvous(ctx context.Context, priv ed25519.PrivateKey, seq uint64, payload []byte) (string, error) {
	k, err := c.putter.PutRendezvous(ctx, priv, seq, payload)
	c.m.dhtPuts.With(okLabel(err)).Inc()
	return k, err
}

func (c countingDHT) GetRendezvous(ctx context.Context, key string) (ip.RendezvousRecord, error) {
	r, err := c.getter.GetRendezvous(ctx, key)
	c.m.dhtGets.With(foundLabel(err, routing.ErrNotFound)).Inc()
	return r, err
}
