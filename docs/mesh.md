# The radio in the daemon (`openaimd run --radio`, M2)

How the daemon uses a Meshtastic radio: design §6.2 (the mesh transport), §7 (reachability and the send policy) and §8.8
(ACKs per route). The pieces are `internal/transport/mesh` (the radio link), `internal/airtime` (the budget),
`internal/router` (where a message goes, [routing.md](routing.md)) and `internal/daemon/net_radio.go` (the wiring
described here).

## Running with a radio

    openaimd run --radio /dev/ttyUSB0          # serial (COM3 on Windows)
    openaimd run --radio tcp:meshtastic.local  # a radio on the network (port 4403 unless given)

By default the radio runs beside the IP network. With `--no-ip` it runs alone ([Radio only](#radio-only---no-ip)).
`--offline` means no network at all, IP or radio, so `--radio` (and `--no-ip`) with `--offline` is a usage error.
There is no config-file setting yet; `openaimd run` reads only `network.json`, which describes the IP network.

| `openaimd run` | IP network | Radio |
|----------------|------------|-------|
| (no flags) | yes | no |
| `--radio SPEC` | yes | yes |
| `--radio SPEC --no-ip` | no | yes |
| `--offline` | no | no (messages stay queued) |

The daemon keeps the radio connected for its whole life. When the link drops or the radio reboots it reconnects
with exponential backoff (1 s, doubling to 1 min; back to 1 s after a connection that lasted a minute). Each
connect and each loss calls `Router.RadioChanged`, so queued messages are flushed to the new state.

On every connect the daemon makes sure the radio has a channel named `OpenAIM` (`Radio.EnsureChannel`), creating it in
a free secondary slot if needed. An existing `OpenAIM` channel is used as it is. If the channel can't be set up, DMs
still work and `openaim status` warns that broadcasts won't.

## The channel key

Meshtastic radios share broadcasts only on a channel whose **name and PSK both match**. The daemon creates the
`OpenAIM` channel with the PSK

    SHA-256("openaim/v1/channel-psk")   (32 bytes, daemon.DefaultChannelPSK)

the same for every user. Broadcasts matter: they carry IMs to buddies whose node number we don't know, ACKs for
broadcast IMs, and presence beacons. With per-user keys, OpenAIM users nearby wouldn't hear each other at all.

The key adds no secrecy and doesn't need to: every OpenAIM frame is end-to-end encrypted and authenticated before it
reaches the radio (spec/wire.md). It is a public constant, like Meshtastic's own well-known default channel key. What
it gives is a separate channel, so other Meshtastic traffic and OpenAIM frames don't get in each other's way.

`--radio-channel-psk BASE64` (16 or 32 bytes) creates the channel with another key, which splits a group off the
shared channel: they hear only each other's broadcasts. It changes nothing if the radio already has an `OpenAIM`
channel. spec/wire.md §10 lists whether the name and PSK should become protocol constants.

## Sending

The radio is the router's `MeshSender`. Every frame goes through one **airtime governor** (docs/airtime.md),
created at the radio's first connect from its LoRa config (region and modem preset) and kept for the daemon's life.
The radio's `DeviceMetrics` and `QueueStatus` feed `Governor.Observe`.

| Traffic | Governor class | Sent by |
|---------|----------------|---------|
| IM frames, DM or broadcast | `IM` | `Radio.StartDM` (want_ack) / `Radio.Broadcast` |
| Buddy requests (`FIRST_CONTACT`), DM or broadcast | `IM` | `Radio.SendDMNoAck` / `Radio.Broadcast` |
| ACK broadcasts | `Ack` | `Radio.Broadcast` |
| Presence beacons | `Presence`, key `beacon`, stale after 5 min | `Radio.Broadcast` |

The router tells ACKs from messages with `router.MeshTrafficOf(ctx)`. A DM's size counts the 12 bytes of
Meshtastic PKC overhead (`airtime.PKCOverhead`). Because the governor's `Send` must return promptly, a DM is
started in `Send` (`Radio.StartDM`) and its firmware ack is awaited afterwards (`PendingDM.Wait`). Frames of one
message go one at a time; a DM stops at the first frame the radio couldn't get acked.

`Available` is true while the radio is connected.

## Receiving

Frames from the radio take the same path as frames from IP sessions (`handleFrameVia`), with the arrival route the
router acks by: a DM to our node is `ViaMeshDM`, anything else `ViaMeshBroadcast` (design §8.8). Kind 4 (`BEACON`)
goes to the beacon receiver (`handleBeaconFrame`). Kind 3 (`FIRST_CONTACT`) takes the first-contact path
([Buddy requests](#buddy-requests)). IP-layout kinds (`DATA_IP`, `FIRST_CONTACT_IP`) never belong on the mesh and are
dropped.

A packet's Meshtastic `from` is unauthenticated, so **reachability is never learned from it** (design §7.1).

A buddy's message delivered over the radio (not a duplicate, sealed within 10 minutes of our clock) is proof they are
there now: presence gets it as `HeardLive`, as it gets beacons as `ReceivedLive` (docs/presence.md).

## Reachability

- **Our node.** Our REACH bodies carry `mesh.node_num` once the radio has first connected (a REACH without it says
  "no radio"), and our PRESENCE carries `my_mesh_node` (`Tracker.SetMeshNode`), so beacons do too. The last
  known node is kept while the radio is disconnected.
- **Buddies' nodes** come only from authenticated content: REACH (including the one in `BUDDY_REQUEST` and
  `BUDDY_ACCEPT`) as `FromReach`, PRESENCE bodies and beacons as `FromPresence` (`ReachTable.UpdateMesh`). An
  accepted hint calls `Router.MeshRouteChanged`.
- **Heard recently.** `ReachTable.NodeDB` reads the radio's NodeDB: the DM path is used only for a node heard
  within `HeardWindow` (default 2 h). It says nothing about who a node belongs to. A buddy's node heard again after
  a quiet spell wakes the router ([Hearing a buddy's node](#hearing-a-buddys-node)).

## Message layouts

An IM that fits the mesh layout (four 200-byte fragments: 657 bytes of text, 656 past seq 127) is sealed in it and
can take any route. A longer one, up to the IP layout's capacity, is sealed in the IP layout and is **IP-only**
(`Message.ip_only`). While such a message's buddy is reachable only by radio, the router holds it and the daemon
publishes `message_updated` with `waiting: "ip-only"`. `openaim send` notes on stderr that a message is IP-only;
history, `watch` and the TUI show it, and show `via radio` / `by radio` for messages sent over the mesh.

## Buddy requests

A buddy request is a `FIRST_CONTACT` (spec/wire.md §11), sealed once and resent as the same bytes until it is answered
or leaves the 14-day window (`RedeliverRequests`, every `RedeliverInterval`, 10 min). `deliverFirstContact`
(internal/daemon/net_firstcontact.go) decides each send:

1. **IP first.** A request with an IP target (the invite's contact hint, or a handle's inbox hint) goes there over
   IP, as without a radio. Radio-only (`--no-ip`) IP is never tried, so every send is a mesh send.
2. **The mesh when IP can't take it.** With the radio connected, a mesh-layout request that has no IP target, or
   whose IP send just failed, goes by mesh, in exactly one way:
   - as a **DM to the recipient's node** if the invite link named one (its `m` parameter, below);
   - else as a **broadcast** on the OpenAIM channel. Every OpenAIM node in range tries it (one X25519 a
     fragment, under its first-contact rate limit) and only the recipient can open it.

   Never both, and never a DM to a node learned any other way: a stranger's Meshtastic `from` and NodeDB are
   unauthenticated, and a pending request has no REACH or beacon from them.
3. **Mesh sends back off.** The first goes at once; then one after `RedeliverInterval`, and twice the gap each time,
   up to `RequestMeshMaxGap` (6 h): about four a day for a request that has waited a few hours. IP retries are not
   limited. The backoff lives in memory, so after a restart each request may go by mesh once at once.
   `ResendRequest` seals a new request (new `e` and `msg_id`), which goes at once.
4. **IP-layout requests never go on the mesh.**

Mesh sends go through the airtime governor as `IM` traffic. The DM is sent **without want_ack**, so the
recipient's radio sends no routing ACK: an unaccepted first contact costs the recipient no airtime (design §5.4, §7.5).
Nothing confirms delivery; the backed-off resends stand in for that. `openaim_mesh_requests_sent_total` counts them.

**Fitting the mesh.** A request is sealed in the mesh layout when it fits two fragments (236 B of inner payload,
229 B of body). Without a radio a request that doesn't fit is sealed in the IP layout, as before. With a radio
(connected or not) the daemon first trims it (`trimForMesh`), leaving out in turn, only as far as needed:

1. the recovery key, and then CAPS: both travel again in the `BUDDY_ACCEPT` the requester sends back once
   accepted (spec/wire.md §11.6);
2. the REACH's IP addresses, last first (relay circuits come first), then its IP hint. The mesh hint stays, so the
   accept can come back by radio; the accepter finds us on IP by rendezvous lookups.

The display name and greeting are never cut. A request still too big (a long name with a long greeting) is sealed in
the IP layout and is IP-only: the daemon logs it, and with no IP target it stays queued.

**Invite links name our node.** With a radio that has connected, `CreateInvite` adds `m=<node>` (eight lowercase hex
digits) to the link: `openaim:add/<key>?h=<handle>&c=<contact hint>&m=a1b2c3d4`. The node is vouched for the way
the key is, by whoever handed over the link, and a wrong one only sends a request that nobody else can open to the
wrong radio. Links without `m` parse as before; builds older than `m` refuse links with it (an unknown parameter),
which is why it is added only with a radio. The node is stored with the request (`request_out.mesh_node`), and
`ResendRequest` reuses it.

**Receiving.** Kind 3 frames from the radio take the same path as from IP: the per-transport rate limit (the `mesh`
bucket), trial decryption, dedup and reassembly (`handleFirstContact`). Nothing is ever sent in reply, on any route:
not an ACK, not a duplicate's answer. The request waits as `pending_in` until the user accepts; the `BUDDY_ACCEPT`
then goes through the router, by mesh DM to the node in the request's REACH (heard: the request itself came from
it) when IP can't take it. A crossed request (both added each other) is an acceptance, and its `BUDDY_ACCEPT` goes
the same way.

`TestRadioBuddyRequestOverMesh` and `TestRadioOnlyBuddyRequestOverMesh`, `TestRadioBuddyRequestBroadcast` and
`TestRadioBuddyRequestResend` (internal/daemon/net_firstcontact_test.go) cover two daemons with radios and no IP
route (or no IP transport at all) becoming buddies by invite and talking, the broadcast with no node, and both
kinds of resend.

## Status and metrics

`openaim status` has a `Radio` line (connected, node, region and preset, channel utilization) and one line per
setup warning (`Radio.Warnings`: no region, transmit disabled, licensed mode, no `OpenAIM` channel, MQTT uplink or
downlink, a node name containing the display name). `--verbose` adds the channel slot, telemetry, frame counts and
the airtime budget. docs/metrics.md lists the metrics.

## Falling over between IP and the mesh

The M2 exit test (`TestNetworkMeshFailover`, internal/daemon/net_failover_test.go; design §14) runs two daemons
with IP through a loopback relay and radios on one `FakeMesh`, and cuts one side's IP with a connection gater:

- While IP is up every IM goes over IP; the REACH bodies exchanged there tell each side the other's node.
- When a buddy drops off IP, a send on their IP route fails (after up to the router's `DialTimeout`), IP backs off
  and the message goes by mesh DM; later ones go straight to the mesh while IP backs off, and IP is tried again
  each time the backoff ends. Each IM is delivered once, with 30% loss on the air too.
- The buddy stays shown online past the door-close grace and the heartbeat timeout: their messages over the mesh
  and their beacons are proof of life.
- An IM too long for the mesh waits (`waiting: "ip-only"`) and goes over IP once the buddy is reachable there
  again; from then IMs prefer IP.
- With the buddy's node unknown, an IM goes by mesh broadcast and is delivered by their broadcast ACK.

## Losing IP

When a buddy shown present loses their last session with us, whichever side dropped off IP, the daemon sends a
beacon (`beacons.ipLost`, docs/presence.md): their daemon starts the door-close grace (3 min) for us unless it
heard us live on the mesh within `MeshTimeout`, which it hasn't if it came online since our last beacon, or missed
it. The beacon goes as soon as `BeaconMinGap` (1 min) after the last one allows, well within the grace. It is
broadcast, so one serves every buddy who lost us at about the same time, whether one buddy's session went or all of
ours did; and one per `BeaconIPLossGap` (10 min) serves a link that flaps. Without a radio nothing is sent.
`TestNetworkIPLossBeacon` covers it.

## Hearing a buddy's node

A message for a buddy whose node is known but not heard within `HeardWindow` waits (docs/routing.md). The radio
reports every node whose NodeDB last-heard time moves forward (`mesh.RadioConfig.OnNodeHeard`: a packet from it, a
NodeInfo); `ReachTable.NodeHeard` returns at once unless that takes the node from not heard to heard, and then
names the buddies whose current mesh hint is that node (an index of hints by node), and the daemon calls
`Router.MeshRouteChanged` for each, so what waited goes by DM at once instead of at the next reachability update or
IP retry. Spoofing a buddy's node number on the air can wake their queue at most once per quiet spell of
`HeardWindow`, and frames still go only to the node from their authenticated hint. When the radio connects,
`RadioChanged` flushes everyone with the NodeDB it starts with. `TestRadioHeardNodeWakesRouter` covers it.

## Radio only (`--no-ip`)

    openaimd run --radio /dev/ttyUSB0 --no-ip

For a mesh-only user with no internet. `--no-ip` needs `--radio`, and takes none of the IP flags (`--public`,
`--listen`, `--upnp`); `network.json` isn't read. In the daemon it is `NetworkOptions.NoIP`: no libp2p host, no DHT,
no rendezvous publishing or lookups, no relay. Everything else is the code that runs beside IP (`startCore` in
internal/daemon/network.go, shared by both modes):

- **The router** has no IP transport (`router.Config.Transport` nil): IP routes are never taken, and the reach table
  is fed mesh hints only. Mesh-layout messages go by DM or broadcast as above; an IP-only message waits, with
  `waiting: "ip-only"`, as it does whenever the mesh is the only route. ACKs go only by mesh (design §8.8).
- **Presence** is driven by mesh inputs alone: beacons (`ReceivedLive`), buddies' messages heard over the radio
  (`HeardLive`) and PRESENCE bodies that arrive by mesh. With no sessions there is no door-close grace and no
  heartbeat to send; a buddy goes offline `MeshTimeout` (75 min) after they were last heard live, or at once on their
  OFFLINE beacon. Our own state goes out in our beacons, and an OFFLINE one at sign-off.
- **What we send about ourselves.** Our REACH (in buddy requests and accepts) carries our radio's node and no IP hint;
  until the radio first connects we have no REACH at all (one would say "no radio"). Beacons and PRESENCE carry the
  node as with IP. A buddy with IP keeps the IP hint they had for us; a send there fails, IP backs off, and their
  message goes by mesh ([Falling over](#falling-over-between-ip-and-the-mesh)).
- **Status.** `openaim status` shows `Network  IP off, radio only` and the radio line; the API's `Status.network` is
  unset and `Status.radio` set. Lookups (`openaim lookup`) and rotations fail with `OFFLINE`. The router's and
  presence's metrics are there; the IP transport's (`openaim_ip_*` gauges and session counters, DHT, reservations)
  aren't registered.
- **Buddy requests** go by mesh ([Buddy requests](#buddy-requests)): IP is never tried, so every mesh-layout request
  goes as a DM to the invite's node, or a broadcast, from the first send; an IP-only one (too big for the mesh)
  stays queued. Our REACH in it names only our node, so the `BUDDY_ACCEPT` comes back by radio.

The daemon starts and stops cleanly with the radio not there yet: it retries the connection with backoff as above,
and messages wait until the radio is up. `TestRadioOnly`, `TestRadioOnlyNoRadioYet` and `TestRadioOnlyRadioGone`
(internal/daemon/net_radioonly_test.go) cover it.

## Not yet

- A config-file setting for the radio.
- A switch to send a buddy request by radio even when IP can take it.
