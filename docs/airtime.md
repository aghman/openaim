# Airtime governor (`internal/airtime`)

Implements the airtime governor of design.md §6.2. It decides when each frame bound for the Meshtastic radio
may go. The package knows nothing about frames, routes or the mesh transport; the daemon wires it in.

## Inputs and outputs

| Input | Meaning |
|-------|---------|
| `Enqueue(Item)` / `Submit(ctx, Item)` | a frame waiting for airtime: its `Class`, its `Size` in bytes, an optional `Key` and `StaleAfter`, and a `Send(ctx) error` that hands it to the radio |
| `Observe(Telemetry)` | the radio's `DeviceMetrics.channel_utilization` and `air_util_tx`, and `QueueStatus` free/maxlen. Each part is optional. |
| `Run(ctx)` | the loop that calls `Send`, one item at a time. When ctx ends, every queued item ends with `ErrClosed`, and so does every later `Enqueue` |

`Enqueue` returns a `Ticket`: `Done()` is closed when the item has left the governor, and `Err()` then says how.
It is nil when `Send` succeeded. Otherwise it is `Send`'s error, `ErrStale`, `ErrSuperseded`, `ErrCanceled`,
`ErrClosed`, `ErrTooLarge` or `ErrBadItem`. `Ticket.Cancel` takes a still-queued item out. `Submit` waits for the
ticket. If its ctx ends while the item is still queued, the item is canceled.

`Status()` is a snapshot for the UI: queued items and counters per class, the budget, what is used and what
remains, the busy flag and the last telemetry. `RegisterMetrics` exposes the same as `openaim_airtime_*` and
`openaim_radio_*` metrics.

## Rules

- **Priority:** IM > Ack > Presence > Profile > Nearby, FIFO within a class. Priority is strict. The head of the
  first non-empty class goes, or nothing does, so a small presence frame never overtakes an IM that is waiting for
  budget.
- **Budget:** a share (the duty cycle) of a sliding one-hour window. An item goes only if the airtime used plus
  its own estimate stays within its class's limit.
- **Reserve:** IMs and acks may use the whole budget. Presence, Profile and Nearby stop at 80% of it, so the
  last 20% is kept for conversation.
- **Busy channel:** while the last reported `channel_utilization` is at or above the threshold, only IMs and acks
  go. The others wait until a reading below the threshold arrives. Time alone doesn't clear it.
- **Stale items:** an item with `StaleAfter` is dropped (`ErrStale`) once it has waited that long. The governor
  wakes itself for this, so it happens while the item is waiting for budget or for the channel to clear. Stale
  items are dropped before anything else is considered.
- **Superseding:** an item with a `Key` replaces a queued item of the same class with the same key and takes its
  place in the queue. The old one ends with `ErrSuperseded`. Presence beacons use it so only the latest waits.
- **Radio queue:** after a `QueueStatus`, the governor counts free slots down by one per release and doesn't
  release into a full queue. A new `QueueStatus` resets the count. If none arrives for 30 s after the count reached
  zero, one frame goes as a probe. The radio answers every packet with a `QueueStatus`, or refuses the packet and
  `Send` fails. Before the first `QueueStatus` there is no limit.
- **Failed sends:** a `Send` error is returned to the caller and isn't retried here, since retries are the
  router's (§8.8). Its airtime is refunded.

## Accounting

- **Estimate:** each item costs the LoRa time on air of `Size + Overhead` bytes on the configured modem, using
  the Semtech formula (SX1276 datasheet §4.1.1.7, AN1200.13). The firmware uses the same formula
  (`RadioInterface::computeTimeOnAirMsec`). Our 200 B canonical frame on LongFast is **1.91 s**.
- **Local ledger:** every release is recorded with its estimate. Releases older than an hour fall out.
- **Radio reading:** `air_util_tx` is the radio's own share of the last hour spent transmitting. It counts
  everything the radio sent, including its own packets and rebroadcasts of other nodes' traffic. When a reading
  is present it is **authoritative**: used = the reading + our releases since it. The governor can't tell when in
  the hour the radio's airtime was spent, so it assumes the worst case. A reading counts in full until an hour
  after it was taken, then not at all. Without a reading (or once it has expired) the local ledger alone is used.
  The ledger starts empty when the daemon starts.
- The radio may not have transmitted a frame from its queue by the time it reports. Such a frame is counted in
  neither the reading nor the ledger until the next reading. The error is bounded by the radio's queue. The
  firmware enforces the legal limit itself anyway.

## Defaults and where they come from

| Setting | Default | Source |
|---------|---------|--------|
| Modem | LONG_FAST: SF11, 250 kHz, 4/5 | Meshtastic's default preset |
| Presets | SHORT_TURBO SF7/500/4/5, SHORT_FAST SF7/250/4/5, SHORT_SLOW SF8/250/4/5, MEDIUM_FAST SF9/250/4/5, MEDIUM_SLOW SF10/250/4/5, LONG_FAST SF11/250/4/5, LONG_MODERATE SF11/125/4/8, LONG_SLOW SF12/125/4/8, LONG_TURBO SF11/500/4/8 | firmware `modemPresetToParams` (`src/mesh/MeshRadio.h`). These are sub-GHz bandwidths; LORA_24 widens them. |
| Preamble, header, CRC, LDRO | 16 symbols, explicit header, CRC on, LDRO when a symbol exceeds 16 ms | firmware `RadioInterface::preambleLengthDefault` and `computeTimeOnAirMsec` |
| Overhead | 22 B = 16 B `PacketHeader` + 6 B `Data` framing | `MESHTASTIC_HEADER_LENGTH` = 16. 255 − 16 = 239 B of encrypted `Data`, of which `DATA_PAYLOAD_LEN` = 233 may be payload. The 6 B are the PortNum tag and 2-byte varint and the payload tag and 2-byte length. PKC DMs add `PKCOverhead` = 12 B (`MESHTASTIC_PKC_OVERHEAD`), which the caller adds to `Size`. |
| Duty cycle | EU_433, EU_868, EU_N_868, TH, UA_433: 10%. EU_866: 2.5%. UA_868: 1%. Everywhere else: a self-imposed 10%. | the firmware's region table (`RDEF` in `src/mesh/RadioInterface.cpp`). It refuses to transmit past these (`DUTY_CYCLE_LIMIT`). EU_868 is 10% because Meshtastic only uses 869.4–869.65 MHz, the ETSI sub-band where 10% is allowed. |
| Window | 1 hour | the firmware's `air_util_tx` covers the last hour (`utilizationTXPercent`) |
| Lower-class share | 80% of the budget | our choice. The firmware's own "polite" limit for metadata is 50% of the duty cycle (`polite_duty_cycle_percent`). |
| Busy threshold | 25% channel utilization | design §6.2. It matches the firmware's `polite_channel_util_percent` = 25. |
| Queue probe | 30 s | a guess, long enough for the radio to answer |

At 10% the budget is 360 s an hour, about 188 canonical LongFast frames. At UA_868's 1% it is 36 s: 18 frames
for IMs and acks, 15 for the rest.

## Clock and tests

`Config.Clock` has the shape of `router.Clock` (`Now`, `AfterFunc` returning something with `Stop() bool`).
`Timer` is an alias of the unnamed interface `interface{ Stop() bool }`. `router.Timer` is a named type, so a
router fake needs a one-line adapter. If `router.Timer` became the same alias, one fake would fit both.
The tests drive a fake clock and wait for the loop to go idle, so nothing depends on timing.

## In the daemon

[mesh.md](mesh.md) has the wiring: one governor per daemon, made at the radio's first connect from its `LoRaConfig`
(region and preset), fed by `DeviceMetrics` and `QueueStatus`, its metrics registered then. IMs go as `IM`, ACK
broadcasts as `Ack`, beacons as `Presence` (key `beacon`).

## Not yet

- `Profile` and `Nearby` traffic: nothing sends it yet.
