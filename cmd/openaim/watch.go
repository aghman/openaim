package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/aghman/openaim/internal/apipb"
	"github.com/aghman/openaim/internal/awaymsg"
)

var cmdWatch = &command{
	name: "watch", synopsis: "[--until KIND] [--count N]", summary: "print daemon events as they happen, until the daemon stops",
	help: `Human lines, or with --json one event object per line. The first event is
always "ready" (in --json mode a {"ready":{}} line; otherwise a note on
stderr): once it appears, the subscription is in place and nothing after it
is missed. watch exits 0 when the daemon shuts down or on Ctrl-C, and 1 if
it falls too far behind (events were dropped; run it again). --timeout
bounds only the wait for "ready".

--until and --count make watch wait for something, for scripts:
--until KIND prints only events of that kind (the JSON key, e.g.
message_updated, message_received, buddy_request) and exits 0 after
--count of them (default 1); --count N alone exits after any N events.
Then --timeout bounds the whole wait (default 10s; 0 waits forever), and
watch exits 1 if it runs out, the daemon stops, or it is interrupted
first. For example:

  openaim watch --json --until message_updated --count 1 --timeout 30s
`,
	setup: func(fs *flag.FlagSet) runFunc {
		until := fs.String("until", "", "wait for an event of this kind (e.g. message_received)")
		count := fs.Int("count", 0, "exit after this many events (of the --until kind, if given)")
		return func(ctx context.Context, cl *cli, args []string) error {
			if err := nargs(args, 0, 0); err != nil {
				return err
			}
			if *count < 0 {
				return usageErrorf("--count must not be negative")
			}
			if *until != "" && !slices.Contains(eventKinds(), *until) {
				return usageErrorf("unknown event kind %q (one of: %s)", *until, strings.Join(eventKinds(), ", "))
			}
			return cl.watch(ctx, watchGoal{kind: *until, count: *count})
		}
	},
}

// watchGoal is what watch waits for; the zero value waits for nothing (it
// watches until the daemon stops).
type watchGoal struct {
	kind  string // only events of this kind count and print; "" for any
	count int    // how many; 0 means 1 with kind, else no goal
}

func (g watchGoal) active() bool { return g.kind != "" || g.count > 0 }

func (g watchGoal) want() int { return max(g.count, 1) }

func (g watchGoal) String() string {
	what := "event(s)"
	if g.kind != "" {
		what = g.kind + " event(s)"
	}
	return fmt.Sprintf("%d %s", g.want(), what)
}

// eventKind is the name of an event's kind: its field in the Event oneof,
// as in the JSON output ("message_received", ...).
func eventKind(ev *pb.Event) string {
	m := ev.ProtoReflect()
	if f := m.WhichOneof(m.Descriptor().Oneofs().ByName("kind")); f != nil {
		return string(f.Name())
	}
	return ""
}

// eventKinds are the kinds --until accepts: every event but ready.
func eventKinds() []string {
	var kinds []string
	fields := (&pb.Event{}).ProtoReflect().Descriptor().Oneofs().ByName("kind").Fields()
	for i := 0; i < fields.Len(); i++ {
		if n := string(fields.Get(i).Name()); n != "ready" {
			kinds = append(kinds, n)
		}
	}
	return kinds
}

func (cl *cli) watch(ctx context.Context, goal watchGoal) error {
	c, err := cl.client()
	if err != nil {
		return err
	}
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var timedOut atomic.Bool
	var timer *time.Timer
	if cl.g.timeout > 0 {
		timer = time.AfterFunc(cl.g.timeout, func() { timedOut.Store(true); cancel() })
		defer timer.Stop()
	}
	stream, err := c.SubscribeEvents(sctx, &pb.SubscribeEventsRequest{})
	if err != nil {
		return cl.rpcErr(err)
	}
	ready := false
	seen := 0
	unmet := func(why string) error {
		return &cliError{code: exitError, kind: "not_satisfied",
			msg: fmt.Sprintf("%s after %d of %s", why, seen, goal)}
	}
	var names map[string]string
	var me string // what %n stands for in buddies' away messages
	s := cl.style()
	for {
		ev, err := stream.Recv()
		if err != nil {
			switch {
			case !ready && timedOut.Load():
				return cl.rpcErr(status.Error(codes.DeadlineExceeded, "no ready event"))
			case goal.active() && timedOut.Load():
				return &cliError{code: exitError, kind: "timeout",
					msg: fmt.Sprintf("saw %d of %s within %v", seen, goal, cl.g.timeout), hint: "raise --timeout, or 0 to wait forever"}
			case ctx.Err() != nil:
				if goal.active() {
					return unmet("interrupted")
				}
				return nil // interrupted: the normal way to stop watching
			case !ready:
				return cl.rpcErr(err)
			case status.Code(err) == codes.Unavailable:
				if goal.active() {
					return unmet("openaimd shut down")
				}
				if !cl.g.json {
					fmt.Fprintln(cl.e.stderr, "openaimd shut down; done watching.")
				}
				return nil
			case status.Code(err) == codes.ResourceExhausted:
				return &cliError{code: exitError, kind: "lagged", msg: "fell too far behind the daemon's events, so some were dropped",
					hint: "run watch again, and reload any state you keep"}
			case errors.Is(err, context.Canceled):
				if goal.active() {
					return unmet("canceled")
				}
				return nil
			}
			return cl.rpcErr(err)
		}
		if !ready {
			if ev.GetReady() == nil {
				return fmt.Errorf("event stream did not start with ready")
			}
			ready = true
			// Without a goal, --timeout bounds only the wait for ready.
			if timer != nil && !goal.active() && !timer.Stop() && timedOut.Load() {
				return cl.rpcErr(status.Error(codes.DeadlineExceeded, "no ready event"))
			}
			if !cl.g.json {
				// Names for messages, loaded after ready so no change is missed.
				if names, err = cl.buddyNames(ctx); err != nil {
					return err
				}
				st, err := unary(ctx, cl, rpcGetStatus, &pb.GetStatusRequest{})
				if err != nil {
					return err
				}
				me = awaymsg.ReaderName(st.GetDisplayName(), st.GetKeyId())
				fmt.Fprintln(cl.e.stderr, "Watching openaimd events (Ctrl-C to stop).")
			}
		}
		counts := false
		if ev.GetReady() == nil {
			if goal.kind != "" && eventKind(ev) != goal.kind {
				if !cl.g.json {
					formatEvent(s, ev, names, me) // keeps the names current
				}
				continue
			}
			counts = goal.active()
		}
		if cl.g.json {
			if err := cl.emit(ev); err != nil {
				return err
			}
		} else if line := formatEvent(s, ev, names, me); line != "" {
			fmt.Fprintln(cl.e.stdout, line)
		}
		if counts {
			if seen++; seen >= goal.want() {
				return nil
			}
		}
	}
}

// formatEvent is one human line for an event, and keeps names current. me
// is our name for %n in buddies' away messages (awaymsg.ReaderName).
func formatEvent(s style, ev *pb.Event, names map[string]string, me string) string {
	at := s.paint(dim, ev.GetTime().AsTime().Local().Format("15:04:05")) + " "
	buddy := func(b *pb.Buddy) string {
		w := ""
		if hw := handleWarning(b); hw != "" {
			w = ", " + listHandle(b) + " " + hw
		}
		return fmt.Sprintf("%s (%s, %s, %s%s)", buddyName(b), clean(b.GetKeyId()), clean(b.GetGroup()), buddyStateName(b.GetState()), w)
	}
	switch k := ev.GetKind().(type) {
	case *pb.Event_Ready:
		return ""
	case *pb.Event_BuddyAdded:
		names[k.BuddyAdded.GetIdentityKey()] = buddyName(k.BuddyAdded)
		return at + "buddy added: " + buddy(k.BuddyAdded)
	case *pb.Event_BuddyChanged:
		names[k.BuddyChanged.GetIdentityKey()] = buddyName(k.BuddyChanged)
		v := "unverified"
		if k.BuddyChanged.GetVerified() {
			v = "verified"
		}
		line := at + "buddy changed: " + buddy(k.BuddyChanged) + ", " + v
		switch r := k.BuddyChanged.GetRoute(); r {
		case pb.Route_ROUTE_UNSPECIFIED: // an older daemon
		case pb.Route_ROUTE_NONE:
			line += ", no route"
		default:
			line += ", route " + routeName(r)
		}
		return line
	case *pb.Event_BuddyHandleWarning:
		b := k.BuddyHandleWarning
		names[b.GetIdentityKey()] = buddyName(b)
		what := "proves nothing now"
		if b.GetHandleStatus() == pb.HandleStatus_HANDLE_STATUS_MOVED {
			what = "now points to " + keyIDOf(b.GetHandleMovedTo())
		}
		return at + s.paint(yellow, "⚠ handle warning") + ": " + clean(b.GetHandle()) + " " + what + "; " +
			buddyName(b) + " stays pinned to " + clean(b.GetKeyId())
	case *pb.Event_BuddyRemoved:
		delete(names, k.BuddyRemoved.GetIdentityKey())
		return at + "buddy removed: " + buddy(k.BuddyRemoved)
	case *pb.Event_BuddyRequest:
		names[k.BuddyRequest.GetIdentityKey()] = buddyName(k.BuddyRequest)
		return at + s.paint(bold, "buddy request") + " from " + buddy(k.BuddyRequest) + ": " + requestLine(k.BuddyRequest)
	case *pb.Event_MessageQueued:
		m := k.MessageQueued
		return at + fmt.Sprintf("IM to %s queued (%s): ", nameFor(names, m.GetBuddyKey()), clean(m.GetMsgId())) +
			cleanText(m.GetText(), strings.Repeat(" ", 9))
	case *pb.Event_MessageReceived:
		m := k.MessageReceived
		return at + s.paint(bold, nameFor(names, m.GetBuddyKey())) + ": " + cleanText(m.GetText(), strings.Repeat(" ", 9))
	case *pb.Event_PresenceChanged:
		return at + "presence: " + presenceText(k.PresenceChanged)
	case *pb.Event_BuddyPresence:
		p := k.BuddyPresence
		names[p.GetBuddy().GetIdentityKey()] = buddyName(p.GetBuddy())
		line := at + s.paint(bold, buddyName(p.GetBuddy())) + " is " + buddyPresenceText(p.GetBuddy().GetPresence(), me, ev.GetTime().AsTime())
		switch {
		case p.GetDoorOpen():
			line += " (signed on)"
		case p.GetDoorClose():
			line += " (" + clean(p.GetReason()) + ")"
		}
		return line
	case *pb.Event_MessageUpdated:
		u := k.MessageUpdated
		state := deliveryName(u.GetDelivery())
		if r := sentRouteName(u.GetRoute()); r != "" {
			state += " via " + r
		}
		if u.GetWaiting() == "ip-only" {
			state = "waiting: too long for the radio, needs an internet route"
		}
		return at + fmt.Sprintf("IM to %s %s (%s)", nameFor(names, u.GetBuddyKey()), state, clean(u.GetMsgId()))
	}
	return at + "unknown event"
}
