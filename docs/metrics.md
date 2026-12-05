# Local metrics (`internal/metrics`, design §9)

The daemon counts what it sees so you can tell whether the network works the way the design assumes: forgery
attempts, replays, how fast and over which route messages get acked, relay resets, hole punching, handle warnings.
Metrics are **local only**. Nothing is sent anywhere, and nothing is served unless the operator asks for it.

```bash
openaim status --verbose                         # a compact summary under the network rows
openaim metrics                                  # every series, one per line
openaim metrics --json                           # the whole snapshot (GetMetrics), buckets included
openaimd run --metrics-listen 127.0.0.1:9464     # Prometheus text format at http://127.0.0.1:9464/metrics
```

- **Owned by the daemon.** `daemon.Node` makes a `metrics.Registry` at `Open`; there's no global state. Counters
  start at zero when the daemon starts and aren't persisted.
- **No double counting.** Counters a package keeps itself (`ip.Sessions.Stats`, `router.Router.Stats`,
  `presence.Tracker.Stats`, `daemon.Node.FirstContactStats`) are read when a snapshot is taken.
- **Privacy.** A label is one of `kind`, `transport`, `route` or `result`, and each metric declares the values its
  labels can take. Anything else is recorded as `other`. So no key, key ID, peer ID, handle, address or message
  content can become a label, and metric values are only counts, durations and sizes.
- **API.** `GetMetrics` (additive, `proto/openaim/api/v1`) returns the snapshot: families by name, each with its
  series (labels, a value or a summary). `GetStatus` is unchanged.
- **Prometheus.** `--metrics-listen HOST:PORT` serves `GET /metrics` in text format 0.0.4, written by hand (no new
  dependency). It refuses an address that isn't loopback (`127.0.0.1`, `[::1]`, `localhost`), and checks the
  address it actually bound, unless the node runs `--public`. That case is for gateway, mailbox and relay operators
  who scrape from elsewhere and firewall the port themselves. Summaries are exposed as histograms (`_bucket`, `_sum`,
  `_count`), with `<name>_min` and `<name>_max` as gauges.

## Labels

| Label | Values |
|-------|--------|
| `kind` | `data`, `data_ip`, `first_contact`, `first_contact_ip` (from the frame's first byte), `other` |
| `transport` | `ip`, `mesh`, `local` (frames handed in through `HandleFrame`), `other` |
| `route` | `direct`, `relay`, `mesh`, `none`. On delivery metrics, the route the message's latest send actually took (`mesh` for a mesh DM or broadcast), as the session reported it right after the send (kept in the outbox, so it survives restarts); for a message whose route wasn't recorded (sent before this was kept), the route now: the session with the buddy's route peer, or the route's addresses. `none` for a message given up on without ever being sent |
| `result` | per metric: `ok`/`error`, `ok`/`not_found`/`error`, or a handle check result |

## Metrics

Counters end in `_total`. A daemon running radio-only (`openaimd run --no-ip`, docs/mesh.md) registers no gauges or
session counters of the IP transport (`openaim_ip_*` read from the sessions, `openaim_dht_routing_table_peers`,
`openaim_relay_reservations_active`); the IP counters it keeps itself stay at zero.

**Inbound frames** (labels `kind`, `transport`), counted where the frame layer accepts or drops each frame:

| Metric | Counts |
|--------|--------|
| `openaim_frames_received_total` | every frame handed to the inbound path |
| `openaim_frames_aead_failures_total` | failed authentication: forged, corrupted, or a first contact not for us |
| `openaim_frames_unknown_tag_total` | DATA frames whose tag matches no buddy (strangers, blocked, pending-in) |
| `openaim_frames_replay_rejects_total` | authenticated, but the timestamp is outside the acceptance window |
| `openaim_frames_dedup_hits_total` | authenticated fragments seen before (replays and duplicate paths) |
| `openaim_frames_malformed_total` | bad header, msg_id mismatch, bad inner payload |
| `openaim_messages_reassembled_total` | complete, authenticated, in-window messages |

**First contact** (`FirstContactStats`): `openaim_first_contact_{frames,rate_limited,dropped,duplicates,requests,
merged,blocked,wrong_type,overflow,data_requests}_total`.

**Handles and keys:** `openaim_handle_checks_total{result=verified|moved|unverified|unreachable}` (background and
manual re-checks), `openaim_handle_warnings_total{result=moved|unverified}` (warnings shown to the user), and
`openaim_key_change_warnings_total`: a handle that now names another key, or a request or accept carrying a recovery
key other than the pinned one. `openaim_presence_key_rotations_total` counts presence key rotations (after removing or
blocking a buddy), each of which sends the new key to every accepted buddy.
`openaim_beacons_sent_total{result=ok|error}` counts our mesh presence beacons handed to the mesh, and
`openaim_beacons_received_total{result}` every inbound BEACON frame: `accepted`, or dropped as `unknown_tag` (no
buddy's tag), `auth` (AEAD or signature), `replay` (not newer than the last accepted), `stale` (outside the window),
`malformed`, `ignored` (the buddy is no longer accepted) or `error` (a local failure).

**Delivery and ACKs** (with a network):

| Metric | Meaning |
|--------|---------|
| `openaim_acks_total{route}` | outgoing messages fully acked, by the route their latest send took |
| `openaim_ack_latency_seconds{route}` | summary: acked time − first-send time; the first send is kept in the outbox (`first_sent_at`, migration 0007), so messages resumed after a restart count too |
| `openaim_ack_attempts{route}` | summary: sends per fully acked message (1 = no retry) |
| `openaim_delivery_failures_total{route}` | messages given up on |
| `openaim_router_event_drops_total` | delivery events dropped because the daemon fell behind |
| `openaim_router_*_total` | `router.Stats`: sends, send_failures, frames_sent, retries, failed, acks_sent, ack_send_failures, ack_no_route, ack_entries_sent, ack_entries_dropped, ack_entries_received, unknown_acks, bad_acks |

**IP transport:**

| Metric | Meaning |
|--------|---------|
| `openaim_ip_*_total` | `ip.Sessions.Stats`: frames_in, bytes_in, frames_out, bytes_out, bad_frames, streams_evicted (per-peer or global stream limit), global_evictions (the global limit only), rate_limited, idle_closes, queue_drops (queue full, or the peer's share of it), share_drops (the share only), event_drops, migrations (relay → direct), disconnects, sends, send_failures, write_errors, streams_opened, stream_open_failures |
| `openaim_ip_session_ups_total{route}` | sessions coming up or changing path |
| `openaim_ip_relay_resets_total` | relayed sessions that went down (relay resets and circuit limits) |
| `openaim_ip_hole_punches_total{result}` | DCUtR hole punches finished; the success rate is `ok` / all |
| `openaim_ip_rotations_total`, `openaim_ip_rotation_failures_total` | network key rotations, and failed ones |
| `openaim_ip_generation`, `openaim_ip_sessions_up` | gauges |
| `openaim_ip_inbound_streams`, `openaim_ip_inbound_queued`, `openaim_ip_remembered_peers` | gauges (`ip.Sessions.Stats`): inbound streams open, inbound frames waiting for the daemon, peers whose counters are remembered after their session was forgotten |
| `openaim_relay_reservations_total{result}`, `openaim_relay_reservations_active` | reservation attempts; relays holding one now |
| `openaim_dht_routing_table_peers` | gauge |
| `openaim_dht_puts_total{result}`, `openaim_dht_gets_total{result}` | rendezvous record puts and gets to the DHT |
| `openaim_rendezvous_publishes_total{result}`, `openaim_rendezvous_lookups_total{result}` | records published; buddy lookups |

**Radio and airtime** (with `openaimd run --radio`, docs/mesh.md):

| Metric | Meaning |
|--------|---------|
| `openaim_radio_connected` | gauge: 1 while the Meshtastic radio is connected |
| `openaim_radio_connects_total` | connections to the radio: the first, and every reconnect after a drop or reboot |
| `openaim_mesh_frames_in_total`, `openaim_mesh_frames_out_total` | OpenAIM frames received from the radio; frames handed to it (DMs and broadcasts, beacons included) |
| `openaim_mesh_send_failures_total` | frames the radio refused, or the link failed to take |
| `openaim_mesh_ip_frames_dropped_total` | IP-layout frames heard on the mesh, where they never belong (dropped) |
| `openaim_mesh_requests_sent_total` | buddy requests (first contacts) sent by mesh, as a DM or a broadcast (docs/mesh.md, "Buddy requests") |
| `openaim_airtime_<class>_{sent,failed,stale,superseded,canceled}_total`, `openaim_airtime_<class>_queued` | the airtime governor, per class (`im`, `ack`, `presence`, `profile`, `nearby`); registered when the radio first connects |
| `openaim_airtime_{budget,used,local_used}_seconds`, `openaim_airtime_busy` | gauges: the hourly budget, airtime counted against it, our own estimate, and whether the channel is too busy for the low classes |
| `openaim_radio_channel_utilization_percent`, `openaim_radio_air_util_tx_percent`, `openaim_radio_queue_free` | gauges: the radio's own telemetry |

Frames from the radio also count in `openaim_frames_in_total{transport="mesh"}` and the frame-layer metrics above.

**Presence** (`presence.Stats`): `openaim_presence_{sent,send_failures,received,stale,not_accepted,event_drops,
heartbeats,broadcasts}_total`, and the gauge `openaim_buddies_online`. Also `openaim_uptime_seconds`.

## Not yet

- Gateway forwards, proof-of-work rejects, mailbox deposits and quota rejects (M2/M3).
- A diagnostics panel in the TUI and the GUI (design §9) showing these; today it's `openaim status --verbose` and
  `openaim metrics`.
- Messages sent before migration 0007 have no recorded first send or route: their ACKs count without a latency, by
  the route at ACK time.
