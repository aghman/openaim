# Presence state machine (`internal/presence`)

Implements design.md §6.1 and §11.1 for IP, and takes mesh beacons (§6.2, spec/wire.md §12) as an input.

## Inputs and outputs

The daemon owns the transports and the crypto. The `Tracker` only sees:

| Input | Meaning |
|-------|---------|
| `SetBuddies` / `AddBuddy` / `RemoveBuddy` | the accepted set. Every other input naming a buddy outside it returns `ErrNotAccepted` and nothing is sent to them (§5.4). |
| `SessionUp(buddy, peer)` / `SessionDown(buddy, peer)` | `ip.Sessions` Up/Down events, after the daemon has attributed the peer to a buddy. `SessionPeers()` lists the sessions presence has as up, per buddy. |
| `Received(buddy, stamp, *Presence)` | an authenticated PRESENCE (after AEAD, window and dedup checks) |
| `ReceivedLive(buddy, stamp, *Presence)` | the same, for a PRESENCE that is itself proof the buddy is reachable now: a mesh beacon heard on the radio (see [Mesh beacons](#mesh-beacons)) |
| `HeardLive(buddy)` | proof the buddy is reachable now with no PRESENCE body: a fresh message of theirs heard on the radio (see the Mesh note under [Buddy presence](#buddy-presence)) |
| `ReceivedAwayMsg(buddy, *AwayMsg)` | the reply to a fetch |
| `Set` / `SetState` / `SetAwayMessage` / `SetMeshNode` / `Activity` | our own state |

The daemon tells presence about a session only while its peer is attributed to the buddy, so it must not miss
an end (openaim-nxb.67): a Down that never arrives means the grace never starts, and the buddy is shown online
until the heartbeat timeout.

- `ip.Sessions` drops events when its queue is full (`EventDrops`). When the count has risen, the daemon's session
  event loop waits until the queue is empty, then compares the sessions that are up (`Sessions.Peers`) with what
  it has learned from events and with what presence has (`SessionPeers`), and makes up the missing Ups and Downs.
- A peer that stops being attributed to a buddy while its session is up (the oldest beyond the 4 peers remembered
  per buddy, or one now attributed to another buddy) gets a `SessionDown` for that buddy at once. Its real Down
  later is then ignored.

Outputs: PRESENCE bodies through `Sender.SendPresence(ctx, Recipient, *Presence)`, where only the
Tracker can make a `Recipient`, and only for an accepted buddy. `Events()` gives buddy `Transition`s,
`FetchAway` requests, `AwayMessage` arrivals and `OwnChange`s. `AwayReply` answers `ProfileReq{away_msg}`.

## Own presence

- **When we send:** when a buddy's first session comes up ("door open"), when what buddies see changes
  (state, becoming idle or active, away rev, mesh node), when a buddy we had as offline sends an online
  PRESENCE (they may have just accepted us), on a heartbeat every 4 min ± 30 s to each buddy with a
  session up, and OFFLINE on `SignOff`.
- **Coalescing:** sends are coalesced per buddy, built when sent, and never run concurrently for one buddy.
  A failed send is retried after 20 s as an early heartbeat.
- **Heartbeat interval:** 4 min + 30 s is under the 10-minute session idle timeout, so heartbeats also keep
  live sessions open. No separate keepalive is needed.
- **Idle:** idle starts after 10 min without `Activity`. Detection begins with the first `Activity` report,
  so a daemon without a UI never looks idle. `idle_minutes` is at least 1 while idle and grows with each heartbeat.
- **Auto-away:** off by default (`AutoAwayAfter`). It switches Online to Away and switches back on activity.
  An explicit `SetState` turns it off until the next activity.
- **`away_rev`:** a 32-bit FNV-1a hash of the away text, 0 for none. It changes with the text without being
  persisted. Going back to an old text brings back a rev that buddies still have cached.
  The text itself is never in PRESENCE.

## Buddy presence

A buddy's state is set only by their authenticated PRESENCE (§7.1). A session coming up never shows a
buddy online by itself.

| Event | Effect |
|-------|--------|
| PRESENCE ONLINE/AWAY (newer stamp) | state, idle, away rev and mesh node are updated; the heartbeat deadline moves to now + 10 min. A running grace is left alone (see below). |
| PRESENCE OFFLINE | OFFLINE, `signed-off` |
| last session Down while shown online | the grace starts (3 min) |
| PRESENCE ONLINE/AWAY through `Received` with no session up and no grace running | the grace starts (3 min) |
| a session Up, a `ReceivedLive` PRESENCE, or `HeardLive`, within the grace | the grace is cancelled. No transition, so a relay reset doesn't flap. |
| grace expires | OFFLINE, `door-close` |
| no PRESENCE for 2.5 × 4 min = 10 min, and no `ReceivedLive` for `MeshTimeout` (75 min) | OFFLINE, `heartbeat-timeout` |
| last session Down, or a `Received` PRESENCE with none up, within `MeshTimeout` of a `ReceivedLive` or `HeardLive` | no grace starts: the buddy is still on the mesh |
| removed from the accepted set | OFFLINE, `removed`, then forgotten |

- **A PRESENCE is not proof of life:** it says what the buddy's state was when they sent it. One that was in
  flight when their network vanished (a crash, a pulled cable) arrives after their session went down. So a
  PRESENCE through `Received` cancels nothing: the grace only runs while no session with the buddy is up
  (`SessionUp` without a later `SessionDown`), and with none up the body's state is applied (away → online, say)
  while the grace keeps running. A session coming back cancels it. Before, such a late PRESENCE cancelled the
  grace and left the buddy shown online until the heartbeat timeout.
- **A very late PRESENCE:** one delayed past the whole grace finds no session up and no grace running (the door
  already closed). It is applied, and if it shows the buddy online it starts a grace of its own, as a session
  going down would; a session coming up within it cancels it. Without that the buddy would be shown online until
  the heartbeat timeout (openaim-nxb.67). The same holds for a PRESENCE that came with no session ever up. A
  grace that is already running is left alone, so later bodies don't push the door close back.
- **Mesh:** a mesh beacon heard over the radio *is* proof the buddy is there now. The daemon hands those to
  `ReceivedLive`, which also cancels a running grace, so a buddy whose IP session went down but who is still on the
  mesh isn't shown offline. Bodies that came over IP, or that may have been held on the way (a mailbox), go to
  `Received`. Beacons are ~30 minutes apart, so a buddy heard live stays present for `MeshTimeout` (75 minutes: one
  lost beacon plus jitter) after the last one: in that time their last session going down starts no grace, nor does
  a `Received` body with no session up, and the timeout waits for it. A beacon saying OFFLINE (a clean sign-off)
  shows them offline at once. A live body that an IP PRESENCE overtook is stale (its contents are ignored) but still
  counts as proof of life.
- **Mesh traffic:** a buddy's message delivered over the radio (an IM, an ACK, any content type) is proof of life
  too, when it is not a duplicate (so not a replay) and was sealed within `BeaconLiveSkew` (10 min) of our clock
  (the router sends a message's stored frames however late, so an old one proves nothing). The daemon hands it to
  `HeardLive`, which does for a buddy shown present what `ReceivedLive` does: it cancels a running grace, and keeps
  them present for `MeshTimeout`. It changes nothing shown, and a buddy shown offline stays offline: the message
  carries no state, and their next beacon brings them back. So a buddy who drops off IP and goes on talking over
  the radio isn't shown offline at the end of the grace while their last beacon is old (openaim-2zy.10). A
  PRESENCE body in such a message goes to `ReceivedLive`, as a beacon's does.
- **Radio only** (`openaimd run --no-ip`, docs/mesh.md): there are no sessions, so the inputs are beacons, mesh
  traffic and PRESENCE bodies by mesh only. No door-close grace ever starts from a session, and nothing is sent to
  buddies by the tracker (our beacons say it); a buddy goes offline `MeshTimeout` after they were last heard live,
  or at once on an OFFLINE beacon.
- **Stale bodies:** a PRESENCE whose `(timestamp, seq)` is not after the last applied one returns `ErrStale`.
  One exception: once a buddy has been OFFLINE for longer than the grace, any stamp is accepted again, so a
  buddy whose clock stepped back recovers. Replays are already stopped by the frame layer's dedup.
- **Transitions:** a `Transition` is emitted whenever the state, idleness, away rev or mesh node shown for a
  buddy changes. `DoorOpen()` and `DoorClose()` tell the UI when to play the sounds.
- **Away messages:** they're fetched on demand. `FetchAway` fires when the buddy is AWAY with an uncached
  nonzero rev, and again after 2 min if the reply hasn't come. The last 4 revs are cached per buddy.

## Presence key rotation

The presence key (design §5.1) is the symmetric key mesh beacons are sealed with, shared with every accepted
buddy. The daemon (`internal/daemon`, not this package) owns it:

- **Made** on the first accept, stored in the database's `meta` table (`presence_key`), and sent in every
  `BUDDY_ACCEPT`.
- **Rotated** when an accepted buddy is removed or blocked (design §5.4). The removal or block is stored together
  with a "rotation due" mark. A second transaction stores the new key, seals a new `BUDDY_ACCEPT` carrying it into
  the outbox of every remaining accepted buddy (seal once, ack requested), and clears the mark. An older queued
  `BUDDY_ACCEPT` to the same buddy is marked failed, because only the newest one matters. The router sends the new
  accepts and retries until each is acked, so an offline buddy gets the key when it comes back. The buddy who left
  gets nothing. If the daemon stops between the two transactions, the mark makes it rotate on the next start.
  Removing a pending or already-blocked buddy doesn't rotate: they don't hold the current key.
- **Beacon key:** every `BUDDY_ACCEPT` also carries the beacon key that goes with the presence key
  (`frame.BeaconKey(identity, presence key)`, spec/wire.md §12.4). Beacons are signed with it, so a buddy, who holds
  the shared presence key, can read them but not forge them. It is derived, never stored, on our side.
- **Received:** a `BUDDY_ACCEPT` from an accepted buddy replaces the presence key we hold for them, with the beacon
  key that came with it, as a pair (spec/wire.md §11.6). If the key changed, the old pair is kept as
  `prev_presence_key`/`prev_beacon_key` for `PresenceKeyOverlap`
  (1 hour) and used only to decrypt (`store.Peer.PresenceKeys`). That covers beacons sealed before the rotation
  that are still in flight on the mesh, about two beacon intervals. Senders never seal with the old key again, so
  the overlap gives the removed buddy nothing new.
- **Limits:** an older accept that was already sent can arrive after the newer one and put the old key back. Over IP
  sessions frames arrive in order, so this needs a mesh or mailbox route. It lasts until the next rotation or
  re-accept. A remaining buddy who is offline can't read new beacons until the accept reaches them.
- **Delivery tokens** (M3) will be revoked at the same point (`revokeDeliveryTokens`, a TODO until they exist).

## Mesh beacons

The daemon (`internal/daemon/beacons.go`) sends and receives BEACON frames (spec/wire.md §12); the radio and the
airtime governor behind it are attached by the mesh transport.

- **Sending:** a beacon carries our PRESENCE (state, idle minutes, away rev, and our radio's node number when the
  radio knows it), sealed under our current presence key and signed with its beacon key, with a strictly increasing
  timestamp. It goes to a `BeaconSink` (the governor: class Presence, key `beacon` so only the newest waits, stale
  after a few minutes). When: as soon as a sink is attached (startup); on a change of what buddies see (state,
  idleness, away rev, mesh node), at most one per `BeaconMinGap` (1 min), carrying the state at send time, and none
  if it ends up as the last beacon said; every `BeaconInterval` ± `BeaconJitter` (30 ± 5 min) while not signed off;
  when IP to a buddy is lost (below); one OFFLINE beacon on signing off or a clean shutdown. Nothing is sent with no
  sink, no presence key, or no accepted buddy.
- **On losing IP:** when the last session with a buddy shown present goes down (they dropped off IP, or we did and
  lost them all), the daemon asks for a beacon (`beacons.ipLost`), sent as soon as `BeaconMinGap` allows and even if
  it says what the last one said. Their tracker starts the door-close grace for us unless it heard us live within
  `MeshTimeout`, which it hasn't if they came online after our last beacon, or missed it; this beacon, heard within
  the grace (3 min), cancels it. It is broadcast, so one beacon serves every buddy lost at about the same time, and
  at most one is sent per `BeaconIPLossGap` (10 min), however often IP flaps. A buddy shown offline (signed off,
  say) losing their session asks for none, and without a radio nothing happens.
- **Receiving:** a tag table of every accepted buddy's (presence key, beacon key) pairs, the previous pair included
  during its overlap, rebuilt when our day changes, an overlap ends, or a buddy's keys or state change. Blocked and
  pending buddies have no entries, and delivery re-checks that the buddy is still accepted. The newest timestamp
  accepted per buddy is kept in the database (`beacon_newest`, one conditional upsert), so replays stay rejected
  across restarts. An accepted beacon goes to the tracker: `ReceivedLive` if its timestamp is within
  `BeaconLiveSkew` (10 min) of our clock, else `Received` (an old beacon only says what the state was). A nonzero
  node number goes to the mesh hint hook (the router's reach table). Every outcome is counted in
  `openaim_beacons_received_total{result}`; sends in `openaim_beacons_sent_total{result}`.

## Concurrency

One scheduling goroutine runs, plus `SendWorkers` (4) senders. The Sender is never called with the lock held.
`Events()` is buffered (256). When it's full, events are dropped and counted, and `Buddies()` and `Own()` let
the consumer resync. `Close` cancels in-flight sends and closes `Events()`. Time comes from an injectable `Clock`.
