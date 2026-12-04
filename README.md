# openaim
Instant messenger in the style of AOL Instant Messenger, uses both TCP/IP and Meshtastic to communicate.

See [docs/design.md](docs/design.md) for the architecture design (draft), [spec/wire.md](spec/wire.md) for the
wire format draft with its golden vectors, and [spec/backup.md](spec/backup.md) for the backup and keystore files. The M0 spikes:

- [docs/m0-meshtastic-spike.md](docs/m0-meshtastic-spike.md): Go ⇄ Meshtastic radio (`cmd/meshspike`)
- [docs/m0-libp2p-relay-spike.md](docs/m0-libp2p-relay-spike.md): libp2p peers through a circuit relay (`cmd/p2pspike`)

```bash
git submodule update --init   # Meshtastic protobufs (only needed to regenerate internal/meshpb)
go build -o bin/ ./cmd/...
go test ./...
```

## The daemon

`openaimd` owns the identity, buddy list and message store and serves the local gRPC API
([proto/openaim/api/v1/api.proto](proto/openaim/api/v1/api.proto)) on `openaimd.sock` in its data directory
(macOS `~/Library/Application Support/openaim`, Linux `$XDG_DATA_HOME/openaim` or `~/.local/share/openaim`,
Windows `%AppData%\openaim`; override with `--data-dir` or `$OPENAIM_DATA_DIR`). The socket is owner-only: a
mode-0600 Unix socket, or on Windows a named pipe whose ACL admits only you (`openaimd.sock` then names the pipe).

```bash
bin/openaimd init              # create an identity; prints the 24-word recovery phrase once
bin/openaimd init --restore    # or restore one (phrase read from the terminal or stdin)
bin/openaimd                   # unlock, join the network and serve (same as: openaimd run)
bin/openaimd network init      # write network.json (bootstrap and relay nodes) to edit
bin/openaimd run --public      # a relay + DHT bootstrap node with a fixed peer ID, for public machines
```

The keystore passphrase comes from `--passphrase-file`, `$OPENAIM_PASSPHRASE`, or a terminal prompt
without echo; Ctrl-C at any passphrase prompt (here, `openaim backup export`, `openaim tui`) stops at once,
with exit status 130. A keystore file sealed under weaker passphrase-hashing costs than this version's
defaults is re-sealed under them at unlock ([spec/backup.md §3.2](spec/backup.md); `--no-keystore-upgrade` keeps it,
for `openaimd` and for the daemon `openaim tui` runs inside itself).
No community bootstrap or relay nodes are operated yet: list one you run (`--public`) in both daemons'
`network.json`. How the daemon wires the network is in [docs/network.md](docs/network.md).
Regenerate the API stubs with `scripts/gen-apipb.sh` (needs `protoc-gen-go` and `protoc-gen-go-grpc`).

## The CLI

`openaim` is a scriptable client of a running daemon (same `--data-dir` / `$OPENAIM_DATA_DIR`).
Buddies are named by identity key, key ID (`~k3f9`), petname or handle.

```bash
bin/openaim status [--verbose]                       # identity, presence, counts, handle warnings, one network line
                                                     #   ("online via relay, 3 sessions, DHT 12 peers"); --verbose: all of it, metrics
bin/openaim metrics [--json]                         # every local metric (docs/metrics.md)
bin/openaim lookup Bob [--json]                      # look Bob's rendezvous record up in the DHT now: peer ID, addresses, expiry
bin/openaim invite [--qr] [--handle me.example.com]  # our invite link; --qr draws it as a QR code first
bin/openaim add <identity-key> --petname Bob         # add a buddy (pending until they accept)
bin/openaim add 'openaim:add/…?h=…&c=…'              # … or by invite link
bin/openaim add bob.example.com                      # … or by handle (verified first; same as --handle)
bin/openaim add skaterdude99                         # … a bare name is the handle under `openaimd run --registry`
bin/openaim accept|decline|block <buddy>             # answer a buddy request
bin/openaim rename <buddy> Bob [--group Friends]     # your petname and group for a buddy
bin/openaim set-handle Bob bob.example.com           # attach a handle to a buddy: kept only if it proves their pinned key
bin/openaim check-handle Bob                         # re-check a handle: verified / ⚠ moved / ⚠ unverified / unreachable
bin/openaim buddies                                  # the list, by group, with verified marks and handle warnings
bin/openaim verify Bob [--confirm]                   # safety number; --confirm marks it checked
bin/openaim send Bob "you going friday?"             # prints the msg_id
echo "from a script" | bin/openaim send Bob -        # text from stdin
bin/openaim history Bob --limit 20
bin/openaim away "at class. %n, IM me later"; bin/openaim back
bin/openaim away                                     # away again with the saved message (back keeps it); --none: no message
bin/openaim watch --json                             # one event per line until the daemon stops
bin/openaim watch --json --until message_updated --count 1 --timeout 30s  # wait for one event: exit 0, or 1 on timeout
bin/openaim backup export --out ~/oa-backup          # encrypted, owner-only; --show-phrase, --force
bin/openaim remove Bob; bin/openaim shutdown; bin/openaim version
bin/openaim shutdown --wait && bin/openaimd run      # --wait returns once the daemon has released the data dir
```

`--json` prints one JSON object per result (the API's messages in proto3 JSON with `.proto` field names);
errors then go to stderr as `{"error":…,"code":…,"exit_code":…,"reason":…}` (`reason`: the daemon's
ErrorInfo reason, e.g. `HANDLE_LOOKUP_UNAVAILABLE`, when it gave one). Exit codes: 0 ok, 1 error, 2 usage,
3 daemon not running, 4 no such buddy, 5 buddy already added, 130 interrupted (Ctrl-C). The backup passphrase comes from
`--passphrase-file`, `$OPENAIM_BACKUP_PASSPHRASE`, or a terminal prompt. `invite --qr` draws black on white
on a terminal with colors; with `NO_COLOR` or when piped it draws light blocks for light-on-dark terminals.
`openaim help <command>` has the details.

## The TUI

```bash
bin/openaim tui               # buddy list + IM window, against a running openaimd
bin/openaim tui --embedded    # no daemon running? run one inside the TUI while it is open
                              #   (--no-keystore-upgrade: don't re-seal a keystore made under weaker KDF costs)
```

The buddy list (left) shows your groups with who is on, then an Offline group; groups collapse with
Space or ←/→. The IM window (right) shows the history with `[queued]`/`[sent]`/`[delivered]`/`[failed]` marks and
a byte counter for the mesh route ("159 bytes left (1/4)": 159 B in the first fragment, 166 B in each
later one, up to 4 = 657 B; a byte less once the conversation's seq passes 127, as the daemon reports per
buddy). Buddies with an IP session up show 🌐 (direct) or 🌐 relay, as `openaim buddies` does in its ROUTE
column. Contacts whose safety number you haven't checked are italic, with a ⚠ badge
and their key ID. Keys: Tab switch, Enter open/send, Ctrl+N new IM, Ctrl+A away/back, Ctrl+B add
buddy, `v` verify, `x` remove, F1 or `?` help, Ctrl+C quit. If the daemon stops, the TUI says so and
reconnects by itself. Without `--embedded` it asks before starting a daemon; the passphrase then comes from
`--passphrase-file`, `$OPENAIM_PASSPHRASE` or a prompt, before the screen opens. `NO_COLOR` turns colors off
(bold, italic and reverse stay).

The TUI tells the daemon when you type (at most every 30 s), so after 10 minutes without a key buddies
see you as idle. In a buddy's away message (here and in `openaim watch`), `%n` becomes your name (the
`--display-name` openaimd offers buddies, else your key ID), `%d` today's date, `%t` the time and `%%` a `%`;
nothing else is expanded. Buddies signing on and off flash in the status bar.
`--sounds` rings the terminal bell: `im-only` (default) for an IM outside the conversation you're typing in
(or while the terminal is in the background), `on` for sign-on/sign-off too, `off` never.
