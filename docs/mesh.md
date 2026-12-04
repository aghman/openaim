# The radio in the daemon (`openaimd run --radio`, M2)

How the daemon uses a Meshtastic radio: design §6.2 (the mesh transport), §7 (reachability and the send policy) and §8.8
(ACKs per route). The pieces are `internal/transport/mesh` (the radio link), `internal/airtime` (the budget),
`internal/router` (where a message goes, [routing.md](routing.md)) and `internal/daemon/net_radio.go` (the wiring
described here).

## Running with a radio

    openaimd run --radio /dev/ttyUSB0          # serial (COM3 on Windows)
    openaimd run --radio tcp:meshtastic.local  # a radio on the network (port 4403 unless given)

The radio runs beside the IP network: `--radio` with `--offline` is a usage error. There is no config-file setting
yet; `openaimd run` reads only `network.json`, which describes the IP network.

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
goes to the beacon receiver (`handleBeaconFrame`). IP-layout kinds (`DATA_IP`, `FIRST_CONTACT_IP`) never belong on
the mesh and are dropped.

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
  within `HeardWindow` (default 2 h). It says nothing about who a node belongs to.

## Message layouts

An IM that fits the mesh layout (four 200-byte fragments: 657 bytes of text, 656 past seq 127) is sealed in it and
can take any route. A longer one, up to the IP layout's capacity, is sealed in the IP layout and is **IP-only**
(`Message.ip_only`). While such a message's buddy is reachable only by radio, the router holds it and the daemon
publishes `message_updated` with `waiting: "ip-only"`. `openaim send` notes on stderr that a message is IP-only;
history, `watch` and the TUI show it, and show `via radio` / `by radio` for messages sent over the mesh.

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

## Not yet

- A buddy who drops off IP with no beacon of theirs heard in the last `MeshTimeout` (a new buddy, say) and says
  nothing over the mesh before the door-close grace ends is shown offline until their next beacon (up to ~35
  minutes), though IMs still go both ways by radio. Sending a beacon when our IP sessions all go down would close it.
- The router isn't woken when the radio first hears a buddy's known node (a NodeInfo, say): a message held for a
  node not heard recently waits for the next reachability update or IP retry.
- A config-file setting for the radio.
- Mesh without the IP network: the radio needs `NetworkOptions` (the router and presence tracker live there).
