# Send policy and mesh routes (`internal/router`, M2)

This is how the router applies design §7.2 (send policy) and §8.8 (one ACK layer per route), including the mesh
routes. It also lists the choices the design leaves open. The daemon wiring (a radio behind `MeshSender`, the NodeDB,
mesh hints from decrypted bodies) is in [mesh.md](mesh.md); [network.md](network.md) covers the IP side.

## Where a message goes

Each flush takes a buddy's queued messages oldest first. Each message goes along the first route below that it can
take:

1. **IP.** Any route `Reachability.IPRoute` gives: a live session, or an advertised record (REACH, rendezvous)
   that may need a dial. A dial costs at most `DialTimeout`, which is cheap next to airtime. After a Transport
   failure, IP backs off (the same exponential backoff as messages), and **the same message falls through to the
   mesh in the same flush**. At most `Window` messages await an ACK. Retries carry only the fragments the ACK bitmap
   lacks. A router with no `Transport` (a radio-only daemon, `openaimd run --no-ip`, docs/mesh.md) never takes this
   rule, whatever `IPRoute` says, nor sends an ACK over IP; it needs a `Mesh` then.
2. **Mesh**, for messages sealed in the **mesh layout** only, when a radio is connected (`MeshSender.Available`):
   - **DM**, when the buddy's node number is known from authenticated content and our radio heard that node within
     `ReachTable.HeardWindow` (default 2 h; `NodeDB`).
   - **Broadcast**, when the buddy's node number is **unknown** (no unexpired mesh hint), as design §6.2 says.
   - **Neither**, when the buddy's latest hint says it has no radio (node 0), or its node wasn't heard recently. The
     message stays queued. Broadcasting then would go out on the same air the node wasn't heard on.
3. **Gateway** and 4. **mailbox** are M3. The extension point is marked in `Router.flush`: they go after the mesh,
   for messages neither IP nor the mesh took.
5. **Queued.** The buddy is flushed again on `RouteChanged` (any authenticated IP update), `MeshRouteChanged` (any
   accepted mesh hint: `ReachTable.OnMeshChange`; and the buddy's node becoming heard: `ReachTable.NodeHeard`, see
   docs/mesh.md) and `RadioChanged` (the radio came or went).

**IP-layout messages never go on the mesh** (design §8.3). When such a message has no IP route but the buddy has a
mesh route, the router emits one event with `Waiting: WaitIPOnly` (state unchanged). The daemon passes it on as a
`message_updated` event with `waiting: "ip-only"`, which `openaim watch` and the TUI show.

**One mesh path per attempt.** A message is on one mesh path at a time. If the path changes (for example, the node
number becomes known while a broadcast awaits its ACK), the new path is used only once the old attempt is over: the
broadcast's ACK timeout has passed, or an ACK came. IP always wins: an IP route appearing (`RouteChanged`) sends
at once, even during a DM backoff or a broadcast's ACK wait.

## Delivery on the mesh (design §8.8)

| Path | Sending | Delivered | Retries |
|------|---------|-----------|---------|
| DM | `SendDM`: firmware `want_ack`, no app ACK | every fragment acked by the buddy's radio; `Acked` with `Route: "mesh"` | after a firmware failure, `DMRetryBackoff`, then **one** retry of the unacked fragments; then queued |
| Broadcast | `Broadcast`, no `want_ack` | the buddy's app ACK (fragment bitmap); `Acked` with `Route: "mesh"` | the missing fragments only, when an ACK changes the bitmap or after `BroadcastAckTimeout`; **at most 3 sends**; then queued |

A run of attempts on one path is a **round**. A round ends when the message is acked or its attempts are spent. An
authenticated reachability update starts a new round. Firmware acks are merged into the outbox's ACK bitmap like app
ACKs. `sent_route` records `mesh` (migration 0008). Mesh sends count in `Stats.Sends`, `FramesSent` and `Retries`,
and have their own counters (`MeshDMSends`, `MeshDMFailed`, `MeshBroadcasts`, `MeshFramesSent`, `MeshRoundsSpent`,
`MeshAcksSent`).

Round state lives in memory. After a restart, a message last sent on the mesh isn't put on the air again until a
broadcast's ACK timeout has passed since its last attempt. Then it starts a new round.

## Receiving: how a frame arrived decides its ACK

`Router.Received(ctx, buddy, res, via)`:

| Arrival | ACK |
|---------|-----|
| `ViaIP` | app ACK over IP (up to 32 entries per ACK, after `AckDelay`) |
| `ViaMeshDM` | none: the firmware acked it to the sender's radio |
| `ViaMeshBroadcast` | app ACK **by mesh broadcast**, sealed in the mesh layout as **one frame** (up to 8 entries) |
| `ViaMeshBroadcast`, unknown content type | app ACK **over IP only**, never on the mesh (design §7.5); dropped if there is no IP route |

- **Coalescing.** A mesh ACK waits `MeshTiming.AckDelay` (3 frame airtimes) after its latest change, so a message's
  fragments, which arrive seconds apart, are acked together. The wait is capped at 4 `AckDelay`s after the first
  entry, and a full ACK of 8 entries goes at once.
- **Partials.** A partial message that came by broadcast is acked by broadcast: its type is unknown until it is joined,
  and selective repeat needs its bitmap. If the joined message turns out to be of an unknown type, its pending mesh
  entry is withdrawn.
- **Never ack non-buddies.** Only buddies' tags are in the keyring. The daemon leaves blocked and pending-in
  buddies out, so their frames never reach `Received`. Buddies we asked (pending-out) are in it, for their
  BUDDY_ACCEPT.
- **No ACKs for ACKs.** ACKs, and messages without the ack-requested flag, are never acked on any route.

## Mesh hints (design §7.1)

`ReachTable.UpdateMesh(buddy, src, hint, now)` takes `FromReach` (`MeshHintFromReach`; a REACH without a mesh hint
means node 0, no radio) and `FromPresence` (`MeshHintFromPresence`, for PRESENCE bodies and presence beacons;
`my_mesh_node`, valid 24 h; seq orders by timestamp, then inner seq). The rules are the same as for IP hints: a seq
not above the highest seen from that source is stale, an expired hint is ignored, and expired hints are dropped while
their seq stays. Mesh seqs are kept apart from IP seqs, because one REACH carries both under one seq. The newest
unexpired hint across sources wins; of two issued in the same second, the one accepted last wins. The broadcast
address `0xFFFFFFFF` is rejected. `NodeDB` (backed by the radio's NodeDB, which is unauthenticated) only decides
whether the DM path is worth the airtime. It never decides where frames go.

## Timing (`MeshTiming`)

First guesses from design §6.2 (a 200 B frame is ~2 s of airtime on LongFast; hop limit 3). They are to be tuned
from the M0/M2 radio measurements (openaim-2zy.2, openaim-aj2.3). `legs` = hops + 1 (hops from the NodeDB, else
`DefaultHops` = 3; broadcasts always use `DefaultHops`).

| Value | Formula | LongFast examples |
|-------|---------|-------------------|
| `FrameAirtime` | 2 s | |
| `Slack` | 10 s | |
| `AckDelay` (receiver) | 3 × FrameAirtime | 6 s, capped at 24 s |
| `BroadcastAckTimeout(n, hops)` | Slack + AckDelay + FrameAirtime × 2 × (n+1) × legs | 1 frame, 3 hops: 48 s; 4 frames, 3 hops: 96 s |
| `DMRetryBackoff(n, hops)` | FrameAirtime × 15 × (n+1) × legs | 1 frame, 0 hops: 60 s; 4 frames, 3 hops: 10 min |
| `DMSendTimeout(n, hops)` | Slack + FrameAirtime × 8 × n × legs | 4 frames, 3 hops: 266 s |
| `BroadcastSendTimeout(n)` | Slack + FrameAirtime × 2 × n | 4 frames: 26 s |

Mesh sends give up their worker slot while the radio works. `MeshSender` queues and paces them, and that is where the
airtime governor (design §6.2) belongs.

## Choices the design leaves open

1. **Advertised IP before mesh.** Rule 1 says "live IP connection". The router tries any IP route first, live or
   advertised, because a dial is cheap and is how a session comes up. A failed dial backs IP off, and the message
   falls through to the mesh in the same flush.
2. **Broadcast only for an unknown node number.** No broadcast when the node is known but not heard, or when the
   buddy says it has no radio (node 0 in its latest REACH or PRESENCE). This keeps offline IP-only buddies from
   costing airtime once they have told us they have no radio.
3. **Rounds and rule 5.** After a DM round (send and one retry) or a broadcast round (3 sends), the message waits
   for an authenticated reachability update. Every accepted mesh hint counts as one, even with the same node
   number: a fresh beacon is evidence the buddy is back on the air. So does `RouteChanged`, and so does the radio
   coming up. So does the buddy's node being heard after a quiet spell of `HeardWindow` (`ReachTable.NodeHeard`):
   not authenticated, but it only starts a new round toward the node their authenticated hint names, at most once
   per quiet spell.
4. **A DM that fails outright** (`SendDM` returns an error and no acks) counts against the round, so a broken radio
   isn't hammered. It is recorded as an attempt only if the firmware got a frame through.
5. **Early selective repeat.** A broadcast's missing fragments are re-sent as soon as an ACK changes its bitmap,
   not only at the timeout. The receiver's coalescing delay makes that ACK cover the whole burst.
6. **Partial-message ACKs by broadcast** are sent despite the unknown-type rule (see Receiving).
7. **Mesh ACK size**: at most 8 entries, so an ACK is one mesh frame.
