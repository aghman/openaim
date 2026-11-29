package main

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	pb "github.com/aghman/openaim/internal/apipb"
	"github.com/aghman/openaim/internal/frame"
)

var rpcLookupBuddy = func(c pb.DaemonClient, ctx context.Context, r *pb.LookupBuddyRequest) (*pb.LookupBuddyResponse, error) {
	return c.LookupBuddy(ctx, r)
}

// lookupTimeout is lookup's --timeout unless one is given: a lookup may
// take the daemon's whole lookup timeout (30 s by default).
const lookupTimeout = 45 * time.Second

var cmdLookup = &command{
	name: "lookup", synopsis: "<buddy>", summary: "look a buddy up in the DHT now",
	help: `Runs a rendezvous lookup for the buddy now (spec/dht-records.md), as
the daemon does on its own for buddies it has no session with, and prints
what the buddy's record says: their current peer ID and addresses, when
the record was issued and when it expires, and the UTC day it is filed
under. If nothing is found it says why, for each day tried (today,
yesterday, and tomorrow near midnight). A record found also tells the
daemon where the buddy is, and it announces itself there.

Exits 0 whatever the outcome (--json gives it as "found"). The timeout is
45s unless --timeout says otherwise.
`,
	setup: func(*flag.FlagSet) runFunc {
		return func(ctx context.Context, cl *cli, args []string) error {
			if err := nargs(args, 1, 1); err != nil {
				return err
			}
			if cl.g.timeout == defaultTimeout {
				cl.g.timeout = lookupTimeout
			}
			r, err := unary(ctx, cl, rpcLookupBuddy, &pb.LookupBuddyRequest{Buddy: args[0]})
			if err != nil {
				return err
			}
			if cl.g.json {
				return cl.emit(r)
			}
			s := cl.style()
			fmt.Fprintln(cl.e.stdout, lookupHeadline(s, r))
			t := &table{}
			label := func(l string) cell { return cell{text: "  " + l, color: bold} }
			if r.GetFound() {
				t.row(label("Peer"), cell{text: clean(r.GetPeerId())})
				for _, a := range r.GetAddrs() {
					t.row(label("Address"), cell{text: clean(a)})
				}
				t.row(label("Issued"), cell{text: fmtTime(r.GetIssuedAt())})
				t.row(label("Expires"), cell{text: fmtTime(r.GetExpiresAt())})
				t.row(label("Day"), cell{text: fmt.Sprintf("%d (%s UTC), seq %d", r.GetDay(), dayDate(r.GetDay()), r.GetSeq())})
				if e := r.GetError(); e != "" {
					t.row(label("Not used"), cell{text: clean(e), color: yellow})
				}
			} else {
				for _, d := range r.GetDayErrors() {
					t.row(label(fmt.Sprintf("Day %d", d.GetDay())), cell{text: clean(d.GetError()), color: dim})
				}
				if len(r.GetDayErrors()) == 0 && r.GetError() != "" {
					t.row(label("Error"), cell{text: clean(r.GetError()), color: yellow})
				}
			}
			t.row(label("Took"), cell{text: r.GetTook().AsDuration().Round(time.Millisecond).String()})
			t.write(cl.e.stdout, s)
			return nil
		}
	},
}

// lookupHeadline is lookup's first line: who, and whether a record was
// found.
func lookupHeadline(s style, r *pb.LookupBuddyResponse) string {
	b := r.GetBuddy()
	who := buddyName(b) + " (" + clean(b.GetKeyId()) + ")"
	if r.GetFound() {
		return fmt.Sprintf("%s: %s", who, s.paint(green, "found"))
	}
	days := make([]string, len(r.GetDaysTried()))
	for i, d := range r.GetDaysTried() {
		days[i] = fmt.Sprint(d)
	}
	return fmt.Sprintf("%s: %s (days tried: %s)", who, s.paint(yellow, "no record found"), strings.Join(days, ", "))
}

// dayDate is a UTC day number (days since the OpenAIM epoch) as a date.
func dayDate(day uint32) string {
	return frame.Epoch.Add(time.Duration(day) * 24 * time.Hour).Format("2006-01-02")
}
