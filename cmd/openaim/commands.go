package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	pb "github.com/aghman/openaim/internal/apipb"
	"github.com/aghman/openaim/internal/daemon"
)

// unary runs one RPC with the timeout and maps its error.
func unary[Req, Resp any](ctx context.Context, cl *cli, f func(pb.DaemonClient, context.Context, Req) (Resp, error), req Req) (Resp, error) {
	var zero Resp
	c, err := cl.client()
	if err != nil {
		return zero, err
	}
	cctx, cancel := cl.call(ctx)
	defer cancel()
	resp, err := f(c, cctx, req)
	if err != nil {
		return zero, cl.rpcErr(err)
	}
	return resp, nil
}

// Method values on the client interface, for unary.
var (
	rpcGetStatus = func(c pb.DaemonClient, ctx context.Context, r *pb.GetStatusRequest) (*pb.Status, error) {
		return c.GetStatus(ctx, r)
	}
	rpcListBuddies = func(c pb.DaemonClient, ctx context.Context, r *pb.ListBuddiesRequest) (*pb.ListBuddiesResponse, error) {
		return c.ListBuddies(ctx, r)
	}
	rpcAddBuddy = func(c pb.DaemonClient, ctx context.Context, r *pb.AddBuddyRequest) (*pb.Buddy, error) {
		return c.AddBuddy(ctx, r)
	}
	rpcRemoveBuddy = func(c pb.DaemonClient, ctx context.Context, r *pb.RemoveBuddyRequest) (*pb.RemoveBuddyResponse, error) {
		return c.RemoveBuddy(ctx, r)
	}
	rpcSetVerified = func(c pb.DaemonClient, ctx context.Context, r *pb.SetBuddyVerifiedRequest) (*pb.Buddy, error) {
		return c.SetBuddyVerified(ctx, r)
	}
	rpcSafetyNumber = func(c pb.DaemonClient, ctx context.Context, r *pb.GetSafetyNumberRequest) (*pb.SafetyNumber, error) {
		return c.GetSafetyNumber(ctx, r)
	}
	rpcSendIM = func(c pb.DaemonClient, ctx context.Context, r *pb.SendIMRequest) (*pb.SendIMResponse, error) {
		return c.SendIM(ctx, r)
	}
	rpcHistory = func(c pb.DaemonClient, ctx context.Context, r *pb.HistoryRequest) (*pb.HistoryResponse, error) {
		return c.History(ctx, r)
	}
	rpcSetPresence = func(c pb.DaemonClient, ctx context.Context, r *pb.SetPresenceRequest) (*pb.Presence, error) {
		return c.SetPresence(ctx, r)
	}
	rpcExportBackup = func(c pb.DaemonClient, ctx context.Context, r *pb.ExportBackupRequest) (*pb.ExportBackupResponse, error) {
		return c.ExportBackup(ctx, r)
	}
	rpcShutdown = func(c pb.DaemonClient, ctx context.Context, r *pb.ShutdownRequest) (*pb.ShutdownResponse, error) {
		return c.Shutdown(ctx, r)
	}
)

// ---- status

var cmdStatus = &command{
	name: "status", synopsis: "[--verbose]", summary: "show our identity, presence, counts and network",
	help: `Prints the identity key and key ID, presence, buddy count (and how many
buddies have handle warnings), queued messages, and one line on the
network, e.g. "online via relay, 3 sessions, DHT 12 peers", "offline" or,
radio-only (openaimd run --no-ip), "IP off, radio only".
With a radio (openaimd run --radio) a line on it, e.g. "connected, node
!a1b2c3d4, US LONG_FAST, channel 12% busy", and any warnings about its
setup (an MQTT uplink, a node name that names you, no region set).
--verbose adds everything else the daemon reports: version, data dir,
start time, uptime, the buddy counts by state, the network in detail (our
current peer ID, relay reservations, listen addresses, DHT, and every
session: the buddy it belongs to, direct or relay, and since when), the
radio in detail (channel, telemetry, frames, the airtime budget),
and a summary of the local metrics: rejected frames, deliveries and ACK
latency, relay resets, handle warnings ("openaim metrics" has them all).
--json prints the status only.
`,
	setup: func(fs *flag.FlagSet) runFunc {
		verbose := fs.Bool("verbose", false, "show everything the daemon reports")
		fs.BoolVar(verbose, "v", false, "short for --verbose")
		return func(ctx context.Context, cl *cli, args []string) error {
			if err := nargs(args, 0, 0); err != nil {
				return err
			}
			st, err := unary(ctx, cl, rpcGetStatus, &pb.GetStatusRequest{})
			if err != nil {
				return err
			}
			if cl.g.json {
				return cl.emit(st)
			}
			s := cl.style()
			t := &table{}
			label := func(l string) cell { return cell{text: l, color: bold} }
			t.row(label("Identity"), cell{text: clean(st.GetKeyId()) + "  " + clean(st.GetIdentityKey())})
			t.row(label("Presence"), cell{text: presenceText(st.GetPresence())})
			bc := st.GetBuddies()
			t.row(label("Buddies"), cell{text: fmt.Sprint(bc.GetTotal())})
			if w := st.GetHandleWarnings(); w > 0 {
				t.row(label("Warnings"), cell{text: fmt.Sprintf("⚠ %d buddy handle(s) moved or unverified (openaim buddies)", w), color: yellow})
			}
			t.row(label("Queued"), cell{text: fmt.Sprintf("%d message(s)", st.GetQueuedMessages())})
			t.row(label("Network"), networkSummary(st.GetNetwork(), st.GetRadio()))
			if r := st.GetRadio(); r != nil {
				t.row(label("Radio"), radioSummary(r))
				for _, w := range r.GetWarnings() {
					t.row(label("Warning"), cell{text: "⚠ radio: " + clean(w.GetMessage()), color: yellow})
				}
			}
			if *verbose {
				t.row(label("By state"), cell{text: fmt.Sprintf("%d accepted, %d pending-out, %d pending-in, %d blocked",
					bc.GetAccepted(), bc.GetPendingOut(), bc.GetPendingIn(), bc.GetBlocked())})
				rk := "none"
				if st.GetRecoveryKey() != "" {
					rk = clean(st.GetRecoveryKey())
				}
				t.row(label("Recovery"), cell{text: rk})
				reg := "none (openaimd run --registry)"
				if st.GetHandleRegistry() != "" {
					reg = clean(st.GetHandleRegistry())
				}
				t.row(label("Registry"), cell{text: reg})
				t.row(label("Since"), cell{text: fmtTime(st.GetPresence().GetSince())})
				t.row(label("Version"), cell{text: clean(st.GetVersion())})
				t.row(label("Data dir"), cell{text: clean(st.GetDataDir())})
				t.row(label("Started"), cell{text: fmtTime(st.GetStartedAt())})
				t.row(label("Uptime"), cell{text: fmtDuration(st.GetUptime())})
				networkRows(t, label, st.GetNetwork())
				radioRows(t, label, st.GetRadio())
				if err := cl.metricsRows(ctx, t, label); err != nil {
					return err
				}
			}
			t.write(cl.e.stdout, s)
			return nil
		}
	},
}

// ---- buddies

var cmdBuddies = &command{
	name: "buddies", summary: "list buddies by group",
	help: `Columns: group, name (petname, else short handle, else key ID), handle if
any buddy has one, key ID, state, whether you verified the safety number,
presence, and, when a session with any buddy is up, its route: "direct"
or "relay" (an IP session over a direct connection or through a circuit
relay), "-" for none. Unverified buddies are marked; compare with "openaim verify".
A handle that no longer proves the buddy's key is marked "⚠ moved" or
"⚠ unverified" and listed under the table; "openaim check-handle" checks
it again.
`,
	setup: func(*flag.FlagSet) runFunc {
		return func(ctx context.Context, cl *cli, args []string) error {
			if err := nargs(args, 0, 0); err != nil {
				return err
			}
			list, err := unary(ctx, cl, rpcListBuddies, &pb.ListBuddiesRequest{})
			if err != nil {
				return err
			}
			if cl.g.json {
				return cl.emit(list)
			}
			bs := list.GetBuddies()
			if len(bs) == 0 {
				fmt.Fprintln(cl.e.stdout, "No buddies yet. Add one with: openaim add <identity-key | invite-link | handle>")
				return nil
			}
			handles, routes := false, false
			for _, b := range bs {
				handles = handles || b.GetHandle() != ""
				routes = routes || routeName(b.GetRoute()) != ""
			}
			t := &table{}
			head := []cell{{text: "GROUP"}, {text: "NAME"}}
			if handles {
				head = append(head, cell{text: "HANDLE"})
			}
			head = append(head, cell{text: "KEY ID"}, cell{text: "STATE"}, cell{text: "VERIFIED"}, cell{text: "PRESENCE"})
			if routes {
				head = append(head, cell{text: "ROUTE"})
			}
			for i := range head {
				head[i].color = bold
			}
			t.row(head...)
			prevGroup := ""
			for i, b := range bs {
				group := clean(b.GetGroup())
				gc := cell{text: group, color: bold}
				if i > 0 && group == prevGroup {
					gc = cell{}
				}
				prevGroup = group
				row := []cell{gc, {text: buddyName(b)}}
				if handles {
					h := cell{text: listHandle(b)}
					if h.text == "" {
						h.text = "-"
					}
					if w := handleWarning(b); w != "" {
						h = cell{text: h.text + " " + w, color: yellow}
					}
					row = append(row, h)
				}
				verified := cell{text: "unverified", color: yellow}
				if b.GetVerified() {
					verified = cell{text: "✓", color: green}
				}
				state := cell{text: buddyStateName(b.GetState())}
				if b.GetState() == pb.BuddyState_BUDDY_STATE_BLOCKED {
					state.color = red
				}
				row = append(row, cell{text: clean(b.GetKeyId())}, state, verified,
					cell{text: presenceName(b.GetPresence().GetState()), color: dimIfOffline(b.GetPresence())})
				if routes {
					rt := cell{text: routeName(b.GetRoute())}
					if rt.text == "" {
						rt = cell{text: "-", color: dim}
					}
					row = append(row, rt)
				}
				t.row(row...)
			}
			t.write(cl.e.stdout, cl.style())
			var pending, warned []*pb.Buddy
			for _, b := range bs {
				if b.GetState() == pb.BuddyState_BUDDY_STATE_PENDING_IN {
					pending = append(pending, b)
				}
				if handleWarning(b) != "" {
					warned = append(warned, b)
				}
			}
			if len(warned) > 0 {
				fmt.Fprintf(cl.e.stdout, "\n%d handle warning(s): the handle no longer proves the key you added (openaim check-handle <buddy>):\n", len(warned))
				for _, b := range warned {
					what := "proves nothing now"
					if b.GetHandleStatus() == pb.HandleStatus_HANDLE_STATUS_MOVED {
						what = "now points to " + keyIDOf(b.GetHandleMovedTo())
					}
					fmt.Fprintf(cl.e.stdout, "  %s (%s): %s %s; still pinned to %s\n", buddyName(b), clean(b.GetKeyId()),
						clean(b.GetHandle()), what, clean(b.GetKeyId()))
				}
			}
			if len(pending) > 0 {
				fmt.Fprintf(cl.e.stdout, "\n%d buddy request(s) waiting (openaim accept|decline|block <buddy>):\n", len(pending))
				for _, b := range pending {
					fmt.Fprintf(cl.e.stdout, "  %s: %s\n", clean(b.GetKeyId()), requestLine(b))
				}
			}
			return nil
		}
	},
}

// routeName is "direct" or "relay" for a buddy with a session up, else "".
func routeName(r pb.Route) string {
	switch r {
	case pb.Route_ROUTE_IP_DIRECT:
		return "direct"
	case pb.Route_ROUTE_IP_RELAY:
		return "relay"
	}
	return ""
}

func dimIfOffline(p *pb.Presence) string {
	if p.GetState() == pb.PresenceState_PRESENCE_STATE_OFFLINE {
		return dim
	}
	return ""
}

// ---- remove

var cmdRemove = &command{
	name: "remove", synopsis: "<buddy>", summary: "remove a buddy with its queued messages and history",
	setup: func(*flag.FlagSet) runFunc {
		return func(ctx context.Context, cl *cli, args []string) error {
			if err := nargs(args, 1, 1); err != nil {
				return err
			}
			r, err := unary(ctx, cl, rpcRemoveBuddy, &pb.RemoveBuddyRequest{Buddy: args[0]})
			if err != nil {
				return err
			}
			b := r.GetBuddy()
			if cl.g.json {
				obj := map[string]any{"removed": args[0]}
				if b != nil {
					raw, err := protoRaw(b)
					if err != nil {
						return err
					}
					obj["buddy"] = raw
				}
				return cl.emit(obj)
			}
			if b == nil { // a daemon from before RemoveBuddyResponse.buddy
				fmt.Fprintf(cl.e.stdout, "Removed %s.\n", clean(args[0]))
				return nil
			}
			fmt.Fprintf(cl.e.stdout, "Removed %s (%s).\n", buddyName(b), clean(b.GetKeyId()))
			return nil
		}
	},
}

// ---- verify

var cmdVerify = &command{
	name: "verify", synopsis: "<buddy> [--confirm | --unverify]", summary: "show a buddy's safety number; --confirm marks it verified",
	help: `The safety number is the same on both sides. Compare it with your buddy
in person or over a call you trust; if it matches, run verify again with
--confirm to mark the buddy verified. --unverify clears the mark.
`,
	setup: func(fs *flag.FlagSet) runFunc {
		confirm := fs.Bool("confirm", false, "mark the buddy verified (after comparing the numbers)")
		unverify := fs.Bool("unverify", false, "clear the verified mark")
		return func(ctx context.Context, cl *cli, args []string) error {
			if err := nargs(args, 1, 1); err != nil {
				return err
			}
			if *confirm && *unverify {
				return usageErrorf("--confirm and --unverify conflict")
			}
			sn, err := unary(ctx, cl, rpcSafetyNumber, &pb.GetSafetyNumberRequest{Buddy: args[0]})
			if err != nil {
				return err
			}
			if *confirm || *unverify {
				// By identity key, so the mark lands on the buddy whose number was shown.
				b, err := unary(ctx, cl, rpcSetVerified, &pb.SetBuddyVerifiedRequest{Buddy: sn.GetBuddy().GetIdentityKey(), Verified: *confirm})
				if err != nil {
					return err
				}
				sn.Buddy = b
			}
			if cl.g.json {
				return cl.emit(sn)
			}
			b := sn.GetBuddy()
			s := cl.style()
			w := cl.e.stdout
			fmt.Fprintf(w, "Safety number with %s (%s):\n\n", buddyName(b), clean(b.GetKeyId()))
			for _, line := range safetyGroups(sn.GetSafetyNumber()) {
				fmt.Fprintf(w, "    %s\n", s.paint(bold, line))
			}
			fmt.Fprintln(w)
			switch {
			case *confirm:
				fmt.Fprintf(w, "%s is now %s.\n", buddyName(b), s.paint(green, "verified"))
			case *unverify:
				fmt.Fprintf(w, "%s is now %s.\n", buddyName(b), s.paint(yellow, "unverified"))
			case b.GetVerified():
				fmt.Fprintf(w, "%s is %s.\n", buddyName(b), s.paint(green, "verified"))
			default:
				fmt.Fprintf(w, "%s is %s. If the number matches theirs, run:\n  openaim verify %s --confirm\n",
					buddyName(b), s.paint(yellow, "unverified"), clean(b.GetKeyId()))
			}
			return nil
		}
	},
}

// ---- send

// maxStdinText bounds what send reads from stdin; the daemon enforces the
// real limit (the IP layout's capacity, a little smaller).
const maxStdinText = 64 << 10

var cmdSend = &command{
	name: "send", synopsis: "<buddy> <text...> | <buddy> -", summary: "send an IM; prints its msg_id",
	noIntersperse: true,
	help: `The words after the buddy are joined with spaces. With "-" the text is
read from stdin (one trailing newline is dropped). Flags must come before
the buddy; everything after it is text. Text longer than the radio can
carry (about 650 bytes) goes only over the internet, and waits while the
buddy is reachable only by radio; send says so on stderr.
`,
	setup: func(*flag.FlagSet) runFunc {
		return func(ctx context.Context, cl *cli, args []string) error {
			if err := nargs(args, 2, -1); err != nil {
				if len(args) == 1 {
					return usageErrorf("no message text")
				}
				return err
			}
			text := strings.Join(args[1:], " ")
			if len(args) == 2 && args[1] == "-" {
				b, err := io.ReadAll(io.LimitReader(cl.e.stdin, maxStdinText+1))
				if err != nil {
					return fmt.Errorf("reading stdin: %w", err)
				}
				if len(b) > maxStdinText {
					return fmt.Errorf("message on stdin is over %d bytes", maxStdinText)
				}
				text = strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
			}
			if text == "" {
				return usageErrorf("no message text")
			}
			r, err := unary(ctx, cl, rpcSendIM, &pb.SendIMRequest{Buddy: args[0], Text: text})
			if err != nil {
				return err
			}
			if cl.g.json {
				return cl.emit(r)
			}
			fmt.Fprintln(cl.e.stdout, clean(r.GetMsgId()))
			if r.GetMessage().GetIpOnly() {
				fmt.Fprintln(cl.e.stderr, "note: too long for the radio; it goes only over the internet (IP)")
			}
			return nil
		}
	},
}

// ---- history

var cmdHistory = &command{
	name: "history", synopsis: "<buddy> [--limit N]", summary: "show recent IMs with a buddy, oldest first",
	setup: func(fs *flag.FlagSet) runFunc {
		limit := fs.Uint("limit", 0, "most recent messages to show (default 100, max 1000)")
		return func(ctx context.Context, cl *cli, args []string) error {
			if err := nargs(args, 1, 1); err != nil {
				return err
			}
			if *limit > 1<<31 {
				return usageErrorf("--limit %d is too large", *limit)
			}
			h, err := unary(ctx, cl, rpcHistory, &pb.HistoryRequest{Buddy: args[0], Limit: uint32(*limit)})
			if err != nil {
				return err
			}
			if cl.g.json {
				return cl.emit(h)
			}
			if len(h.GetMessages()) == 0 {
				fmt.Fprintf(cl.e.stdout, "No messages with %s.\n", clean(args[0]))
				return nil
			}
			names, err := cl.buddyNames(ctx)
			if err != nil {
				return err
			}
			s := cl.style()
			for _, m := range h.GetMessages() {
				fmt.Fprintln(cl.e.stdout, formatMessage(s, m, names))
			}
			return nil
		}
	},
}

// buddyNames maps identity keys to display names, for showing messages.
func (cl *cli) buddyNames(ctx context.Context) (map[string]string, error) {
	list, err := unary(ctx, cl, rpcListBuddies, &pb.ListBuddiesRequest{})
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(list.GetBuddies()))
	for _, b := range list.GetBuddies() {
		names[b.GetIdentityKey()] = buddyName(b)
	}
	return names, nil
}

func nameFor(names map[string]string, key string) string {
	if n, ok := names[key]; ok {
		return n
	}
	if len(key) > 8 {
		key = key[:8] + "…"
	}
	return clean(key)
}

// formatMessage is one IM line: "[time] who: text", plus the delivery
// state of outgoing messages.
func formatMessage(s style, m *pb.Message, names map[string]string) string {
	who := nameFor(names, m.GetBuddyKey())
	color := ""
	suffix := ""
	if m.GetDirection() == pb.Direction_DIRECTION_OUTGOING {
		who, color = "me", dim
		if d := deliveryName(m.GetDelivery()); d != "" {
			if r := sentRouteName(m.GetRoute()); r != "" && m.GetDelivery() != pb.DeliveryState_DELIVERY_STATE_QUEUED {
				d += " via " + r
			}
			if m.GetIpOnly() && m.GetDelivery() != pb.DeliveryState_DELIVERY_STATE_ACKED {
				d += ", IP only"
			}
			suffix = "  " + s.paint(dim, "["+d+"]")
		}
	}
	prefix := "[" + fmtTime(m.GetSentAt()) + "] "
	indent := strings.Repeat(" ", displayWidth(prefix)+displayWidth(who)+2)
	return s.paint(dim, prefix) + s.paint(withBold(color), who) + ": " + cleanText(m.GetText(), indent) + suffix
}

func withBold(c string) string {
	if c == "" {
		return bold
	}
	return c
}

// ---- away / back

var cmdAway = &command{
	name: "away", synopsis: "[--none | message...]", summary: "set yourself away, with an away message",
	help: `The words are joined with spaces. %n, %d and %t in the message become the
reader's name, the date and the time as each buddy reads it (status and
away show it as you wrote it; %% is a literal %). The message is saved:
without one, away reuses the last away message you set (as AIM did), and
"openaim back" keeps it for next time. --none goes away without a message.
The presence persists across daemon restarts.
`,
	noIntersperse: true,
	setup: func(fs *flag.FlagSet) runFunc {
		none := fs.Bool("none", false, "go away without an away message (the saved one is kept)")
		return func(ctx context.Context, cl *cli, args []string) error {
			if *none && len(args) > 0 {
				return usageErrorf("--none takes no message")
			}
			return cl.setPresence(ctx, &pb.SetPresenceRequest{State: pb.PresenceState_PRESENCE_STATE_AWAY,
				AwayMessage: strings.Join(args, " "), UseSavedAwayMessage: len(args) == 0 && !*none})
		}
	},
}

var cmdBack = &command{
	name: "back", summary: "come back from away (online; the away message is kept for next time)",
	setup: func(*flag.FlagSet) runFunc {
		return func(ctx context.Context, cl *cli, args []string) error {
			if err := nargs(args, 0, 0); err != nil {
				return err
			}
			return cl.setPresence(ctx, &pb.SetPresenceRequest{State: pb.PresenceState_PRESENCE_STATE_ONLINE})
		}
	},
}

func (cl *cli) setPresence(ctx context.Context, req *pb.SetPresenceRequest) error {
	p, err := unary(ctx, cl, rpcSetPresence, req)
	if err != nil {
		return err
	}
	if cl.g.json {
		return cl.emit(p)
	}
	fmt.Fprintf(cl.e.stdout, "Presence: %s\n", presenceText(p))
	return nil
}

// ---- shutdown

// defaultShutdownWait bounds shutdown --wait: the daemon's own grace period
// for calls in flight, the sign-off and closing the store take a few seconds.
const defaultShutdownWait = 30 * time.Second

// shutdownPoll is how often shutdown --wait looks at the lock.
const shutdownPoll = 50 * time.Millisecond

var cmdShutdown = &command{
	name: "shutdown", synopsis: "[--wait [--wait-timeout DUR]]", summary: "stop the daemon gracefully",
	help: `The daemon answers at once and then stops: buddies are told we signed
off, the socket is removed and the data directory is released. With --wait,
shutdown returns only once that is done (the data directory's lock is
free), so openaimd can be started again right away; it exits 1 if the
daemon is still stopping after --wait-timeout.
`,
	setup: func(fs *flag.FlagSet) runFunc {
		wait := fs.Bool("wait", false, "wait until the daemon has stopped and released its data directory")
		waitTimeout := fs.Duration("wait-timeout", defaultShutdownWait, "with --wait: how long to wait for the daemon to stop")
		return func(ctx context.Context, cl *cli, args []string) error {
			if err := nargs(args, 0, 0); err != nil {
				return err
			}
			var lock string
			if *wait {
				// The daemon's own data dir: --socket may point anywhere.
				st, err := unary(ctx, cl, rpcGetStatus, &pb.GetStatusRequest{})
				if err != nil {
					return err
				}
				lock = daemon.PathsFor(st.GetDataDir()).Lock
			}
			if _, err := unary(ctx, cl, rpcShutdown, &pb.ShutdownRequest{}); err != nil {
				return err
			}
			if *wait {
				if err := waitUnlocked(ctx, lock, *waitTimeout); err != nil {
					return err
				}
				if cl.g.json {
					return cl.emit(map[string]any{"shutting_down": true, "stopped": true})
				}
				fmt.Fprintln(cl.e.stdout, "openaimd has stopped.")
				return nil
			}
			if cl.g.json {
				return cl.emit(map[string]any{"shutting_down": true})
			}
			fmt.Fprintln(cl.e.stdout, "openaimd is shutting down.")
			return nil
		}
	},
}

// waitUnlocked polls the data directory's lock until no process holds it:
// the daemon has closed its store and network and is gone.
func waitUnlocked(ctx context.Context, lock string, timeout time.Duration) error {
	var deadline <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		deadline = t.C
	}
	tick := time.NewTicker(shutdownPoll)
	defer tick.Stop()
	for {
		held, pid, err := daemon.LockHeld(lock)
		if err != nil {
			return err
		}
		if !held {
			return nil
		}
		select {
		case <-ctx.Done():
			return &cliError{code: exitInterrupted, kind: "canceled", msg: "canceled while openaimd was stopping"}
		case <-deadline:
			who := "openaimd"
			if pid != 0 {
				who = fmt.Sprintf("openaimd (pid %d)", pid)
			}
			return &cliError{code: exitError, kind: "timeout",
				msg: fmt.Sprintf("%s is still stopping after %v", who, timeout), hint: "raise --wait-timeout"}
		case <-tick.C:
		}
	}
}

// ---- version

var cmdVersion = &command{
	name: "version", summary: "print the client version, and the daemon's if it is running",
	setup: func(*flag.FlagSet) runFunc {
		return func(ctx context.Context, cl *cli, args []string) error {
			if err := nargs(args, 0, 0); err != nil {
				return err
			}
			client := daemon.BuildVersion()
			// The daemon is optional here: ask briefly, and don't fail.
			short := *cl
			short.g.timeout = min(cl.g.timeout, 2*time.Second)
			if short.g.timeout <= 0 {
				short.g.timeout = 2 * time.Second
			}
			dv := ""
			st, err := unary(ctx, &short, rpcGetStatus, &pb.GetStatusRequest{})
			cl.conn = short.conn
			if err == nil {
				dv = st.GetVersion()
			}
			var nr *cliError
			notRunning := errors.As(err, &nr) && nr.code == exitNotRunning
			if cl.g.json {
				obj := map[string]any{"client": client}
				if err == nil {
					obj["daemon"] = dv
				}
				return cl.emit(obj)
			}
			fmt.Fprintln(cl.e.stdout, "openaim", client)
			switch {
			case err == nil:
				fmt.Fprintln(cl.e.stdout, "openaimd", clean(dv))
			case notRunning:
				fmt.Fprintln(cl.e.stdout, "openaimd not running")
			default:
				fmt.Fprintln(cl.e.stdout, "openaimd unknown:", clean(err.Error()))
			}
			return nil
		}
	},
}

// networkSummary is status's one line on the IP transport: whether we are
// reachable and how, sessions and DHT peers. r is the radio, if any: with
// one and no IP transport the daemon runs radio-only.
func networkSummary(n *pb.NetworkStatus, r *pb.RadioStatus) cell {
	switch {
	case n == nil && r != nil:
		return cell{text: "IP off, radio only (openaimd run --no-ip)", color: dim}
	case n == nil:
		return cell{text: "offline (openaimd run --offline)", color: dim}
	}
	reserved := len(n.GetRelayAddrs()) > 0
	for _, r := range n.GetRelays() {
		reserved = reserved || r.GetReserved()
	}
	var state string
	color := ""
	switch {
	case n.GetPublic():
		state = "online as a public relay and bootstrap node"
	case reserved:
		state = "online via relay"
	case n.GetSessionsUp() > 0 || n.GetDhtRoutingTable() > 0:
		// Others can't find a way in without a reservation, but we can
		// still reach out.
		state, color = "online, no relay reservation (buddies can't reach us first)", yellow
	default:
		state, color = "connecting (no peers yet)", yellow
	}
	return cell{text: fmt.Sprintf("%s, %s, DHT %s", state, plural(n.GetSessionsUp(), "session"), plural(n.GetDhtRoutingTable(), "peer")), color: color}
}

// plural is "1 session" or "3 sessions".
func plural(n uint32, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// networkRows adds the network in detail to `status --verbose`, under the
// summary line.
func networkRows(t *table, label func(string) cell, n *pb.NetworkStatus) {
	if n == nil {
		return
	}
	mode := ""
	if n.GetPublic() {
		mode = ", public relay and bootstrap node"
	}
	t.row(label("Peer"), cell{text: fmt.Sprintf("%s (generation %d%s)", clean(n.GetPeerId()), n.GetGeneration(), mode)})
	t.row(label("Online"), cell{text: fmt.Sprintf("%d buddies, %d session(s) up", n.GetBuddiesOnline(), n.GetSessionsUp())})
	t.row(label("DHT"), cell{text: fmt.Sprintf("%d peer(s) in the routing table, %d bootstrap node(s) configured",
		n.GetDhtRoutingTable(), n.GetBootstrapPeers())})
	if len(n.GetRelays()) == 0 {
		t.row(label("Relays"), cell{text: "none configured (see openaimd network init)", color: dim})
	}
	for _, r := range n.GetRelays() {
		var state string
		switch {
		case r.GetReserved():
			state = "reserved until " + fmtTime(r.GetExpires())
		case r.GetLastError() != "":
			state = "failed: " + clean(r.GetLastError())
		default:
			state = "not yet tried"
		}
		t.row(label("Relay"), cell{text: clean(r.GetPeerId()) + "  " + state})
	}
	hint := clean(n.GetContactHint())
	if hint == "" {
		hint = "none (no relay reservation)"
	}
	t.row(label("Contact"), cell{text: hint})
	for _, a := range n.GetListenAddrs() {
		t.row(label("Listen"), cell{text: clean(a)})
	}
	for _, p := range n.GetSessions() {
		t.row(label("Session"), sessionCell(p))
	}
}

// sessionCell is one session in `status --verbose`: the buddy (or "-"),
// the path and since when, and the peer ID.
func sessionCell(p *pb.SessionInfo) cell {
	who := "-"
	if p.GetBuddyName() != "" {
		who = clean(p.GetBuddyName())
	}
	var state, color string
	switch {
	case p.GetUp():
		state = clean(p.GetPath()) + " since " + fmtTime(p.GetSince())
	case p.GetKept():
		state, color = "down, reconnecting", yellow
	default:
		state, color = "down", dim
	}
	return cell{text: fmt.Sprintf("%s  %s  %s", who, state, clean(p.GetPeerId())), color: color}
}

// radioSummary is status's one line on the radio.
func radioSummary(r *pb.RadioStatus) cell {
	if !r.GetConnected() {
		text := "disconnected, reconnecting (" + clean(r.GetSpec()) + ")"
		if e := r.GetLastError(); e != "" {
			text += ": " + clean(e)
		}
		return cell{text: text, color: yellow}
	}
	text := fmt.Sprintf("connected, node !%08x, %s %s", r.GetNode(), clean(r.GetRegion()), clean(r.GetModemPreset()))
	if r.GetHasTelemetry() {
		text += fmt.Sprintf(", channel %.0f%% busy", r.GetChannelUtilization())
	}
	color := ""
	if !r.GetChannel() {
		text, color = text+", no OpenAIM channel", yellow
	}
	return cell{text: text, color: color}
}

// radioRows adds the radio in detail to `status --verbose`.
func radioRows(t *table, label func(string) cell, r *pb.RadioStatus) {
	if r == nil {
		return
	}
	conn := fmt.Sprintf("%s, %d connection(s)", clean(r.GetSpec()), r.GetConnects())
	if r.GetConnected() {
		conn += ", up since " + fmtTime(r.GetSince())
	} else if e := r.GetLastError(); e != "" {
		conn += ", last error: " + clean(e)
	}
	t.row(label("Radio dev"), cell{text: conn})
	switch {
	case r.GetChannel():
		ch := fmt.Sprintf("OpenAIM in slot %d", r.GetChannelIndex())
		if r.GetChannelCreated() {
			ch += " (created by openaimd)"
		}
		t.row(label("Channel"), cell{text: ch})
	case r.GetChannelError() != "":
		t.row(label("Channel"), cell{text: "not set up: " + clean(r.GetChannelError()), color: yellow})
	}
	if r.GetConnected() {
		tel := fmt.Sprintf("hop limit %d, %d node(s) in its NodeDB", r.GetHopLimit(), r.GetNodes())
		if r.GetHasTelemetry() {
			tel += fmt.Sprintf(", channel %.1f%% busy, own TX %.1f%%", r.GetChannelUtilization(), r.GetAirUtilTx())
		}
		if r.GetQueueMaxlen() > 0 {
			tel += fmt.Sprintf(", TX queue %d/%d free", r.GetQueueFree(), r.GetQueueMaxlen())
		}
		t.row(label("Mesh"), cell{text: tel})
	}
	t.row(label("Frames"), cell{text: fmt.Sprintf("%d in, %d out, %d send failure(s), %d dropped",
		r.GetFramesIn(), r.GetFramesOut(), r.GetSendFailures(), r.GetDroppedFrames())})
	if a := r.GetAirtime(); a != nil {
		text := fmt.Sprintf("%s of %s used this hour (%.0f%% duty cycle)", fmtDuration(a.GetUsed()),
			fmtDuration(a.GetBudget()), a.GetDutyCyclePercent())
		var queued []string
		for _, c := range a.GetClasses() {
			if c.GetQueued() > 0 {
				queued = append(queued, fmt.Sprintf("%d %s", c.GetQueued(), clean(c.GetName())))
			}
		}
		if len(queued) > 0 {
			text += ", queued: " + strings.Join(queued, ", ")
		}
		color := ""
		if a.GetBusy() {
			text, color = text+", channel busy", yellow
		}
		t.row(label("Airtime"), cell{text: text, color: color})
	}
}
