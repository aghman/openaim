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

## Not yet

- Falling over from IP to the mesh when an IP send fails, and back (openaim-2zy.10).
- A config-file setting for the radio.
- Mesh without the IP network: the radio needs `NetworkOptions` (the router and presence tracker live there).
