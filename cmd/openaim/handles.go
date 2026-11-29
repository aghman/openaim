package main

import (
	"context"
	"flag"
	"fmt"
	"strings"

	pb "github.com/aghman/openaim/internal/apipb"
	"github.com/aghman/openaim/internal/identity"
)

// Adding buddies, by key, invite link or handle, and handle checks.

var rpcCheckHandle = func(c pb.DaemonClient, ctx context.Context, r *pb.CheckHandleRequest) (*pb.CheckHandleResponse, error) {
	return c.CheckHandle(ctx, r)
}

// ---- add

var cmdAdd = &command{
	name: "add", synopsis: "<key | invite-link | handle> [--petname NAME] [--group GROUP] [--greeting TEXT]",
	summary: "add a buddy by identity key, invite link or handle, and send them a request",
	help: `Takes the base32 identity key, a whole invite link
(openaim:add/<key>?h=...&c=...; quote it in the shell), or a handle such
as alice.example.com or @alice.example.com (anything with a dot or a
leading @ is taken for a handle). A bare name such as skaterdude99 is the
handle under the daemon's registry (openaimd run --registry), here
skaterdude99.<registry>. A handle is verified over DNS-over-HTTPS
first and the key it proves is pinned; if it doesn't verify, nothing is
added (exit 1). --handle names the handle explicitly: alone it is the same
as a handle argument; with a key or link the buddy is added either way,
and keeps the handle only if it proves that key (a warning says why not).

A buddy request, with --greeting if given, goes to them; the buddy is
pending-out until they accept. Adding someone who already asked you
accepts their request. Exits 5 if the buddy is already on the list.
`,
	setup: func(fs *flag.FlagSet) runFunc {
		petname := fs.String("petname", "", "your local name for the buddy")
		group := fs.String("group", "", `buddy-list group (default "Buddies")`)
		greeting := fs.String("greeting", "", "a short note sent with the request")
		handle := fs.String("handle", "", "the buddy's handle (kept only if it verifies)")
		return func(ctx context.Context, cl *cli, args []string) error {
			if err := nargs(args, 0, 1); err != nil {
				return err
			}
			req := &pb.AddBuddyRequest{Handle: *handle, Petname: *petname, Group: *group, Greeting: *greeting}
			switch {
			case len(args) == 0 && *handle == "":
				return usageErrorf("give an identity key, an invite link or a handle")
			case len(args) == 0:
			case isInviteLink(args[0]):
				req.InviteLink = args[0]
			case looksLikeHandle(args[0]) || isBareLabel(args[0]):
				if *handle != "" {
					return usageErrorf("two handles given (%q and --handle)", args[0])
				}
				req.Handle = args[0]
			default:
				req.IdentityKey = args[0]
			}
			b, err := unary(ctx, cl, rpcAddBuddy, req)
			if err != nil {
				return err
			}
			if cl.g.json {
				return cl.emit(b)
			}
			w := cl.e.stdout
			fmt.Fprintf(w, "Added %s (%s) to %s; %s.\n", buddyName(b), clean(b.GetKeyId()), clean(b.GetGroup()), buddyStateName(b.GetState()))
			if b.GetHandle() != "" && b.GetHandleStatus() == pb.HandleStatus_HANDLE_STATUS_VERIFIED {
				fmt.Fprintf(w, "Handle %s verified: it proves %s (%s).\n", clean(b.GetHandle()), clean(b.GetKeyId()), clean(b.GetIdentityKey()))
			}
			if e := b.GetHandleError(); e != "" {
				claimed := "from the invite link"
				if req.GetHandle() != "" {
					claimed = clean(req.GetHandle())
				}
				fmt.Fprintf(cl.e.stderr, "warning: handle %s was not kept: %s\n", claimed, clean(strings.TrimPrefix(e, "daemon: ")))
			}
			fmt.Fprintf(w, "Compare safety numbers with: openaim verify %s\n", clean(b.GetKeyId()))
			return nil
		}
	},
}

// looksLikeHandle says whether an add argument is a handle rather than a
// key: base32 keys have neither dots nor an @.
func looksLikeHandle(s string) bool {
	s = strings.TrimSpace(s)
	return strings.HasPrefix(s, "@") || strings.Contains(s, ".")
}

// isBareLabel says whether an add argument is one DNS label, such as
// "skaterdude99", that the daemon expands under its registry. Identity
// keys are 52 base32 characters, so anything of that shape is left to be
// parsed (and reported) as a key.
func isBareLabel(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	if _, err := identity.ParsePublicKeyString(s); err == nil || len(s) == 52 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// ---- set-handle

var rpcSetBuddyHandle = func(c pb.DaemonClient, ctx context.Context, r *pb.SetBuddyHandleRequest) (*pb.Buddy, error) {
	return c.SetBuddyHandle(ctx, r)
}

var cmdSetHandle = &command{
	name: "set-handle", synopsis: "<buddy> <handle> | <buddy> --clear", summary: "attach a verified handle to a buddy you already have",
	help: `Looks the handle up over DNS-over-HTTPS and keeps it only if it proves
the key the buddy was added with; it replaces any handle the buddy had. It
never changes that key: a handle that proves another key, or nothing,
is refused (exit 1) and the buddy is left as it was. A bare name such as
bob is the handle under the daemon's registry. --clear removes the
buddy's handle.
`,
	setup: func(fs *flag.FlagSet) runFunc {
		remove := fs.Bool("clear", false, "remove the buddy's handle")
		return func(ctx context.Context, cl *cli, args []string) error {
			switch {
			case *remove:
				if err := nargs(args, 1, 1); err != nil {
					return err
				}
			default:
				if err := nargs(args, 2, 2); err != nil {
					return err
				}
				if strings.TrimSpace(args[1]) == "" {
					return usageErrorf("empty handle (use --clear to remove one)")
				}
			}
			req := &pb.SetBuddyHandleRequest{Buddy: args[0]}
			if !*remove {
				req.Handle = args[1]
			}
			b, err := unary(ctx, cl, rpcSetBuddyHandle, req)
			if err != nil {
				return err
			}
			if cl.g.json {
				return cl.emit(b)
			}
			s := cl.style()
			if *remove {
				fmt.Fprintf(cl.e.stdout, "%s (%s) has no handle now.\n", buddyName(b), clean(b.GetKeyId()))
				return nil
			}
			fmt.Fprintf(cl.e.stdout, "%s %s: it proves %s (%s); it is now their handle.\n", clean(b.GetHandle()),
				s.paint(green, "verified"), buddyName(b), clean(b.GetKeyId()))
			return nil
		}
	},
}

// ---- check-handle

var cmdCheckHandle = &command{
	name: "check-handle", synopsis: "<buddy>", summary: "re-check a buddy's handle now",
	help: `Looks the buddy's handle up again over DNS-over-HTTPS, as the daemon's
periodic re-check does, and prints the outcome:

  verified     it still proves the key you pinned
  moved        it proves another key now; the buddy stays pinned to the
               key you added, so the handle no longer names them
  unverified   it proves nothing now (no record, or a bad one)
  unreachable  no trustworthy answer; the earlier status stands and the
               daemon tries again later

Exits 0 whatever the outcome (--json gives it as "result"), and 1 if the
buddy has no handle.
`,
	setup: func(*flag.FlagSet) runFunc {
		return func(ctx context.Context, cl *cli, args []string) error {
			if err := nargs(args, 1, 1); err != nil {
				return err
			}
			r, err := unary(ctx, cl, rpcCheckHandle, &pb.CheckHandleRequest{Buddy: args[0]})
			if err != nil {
				return err
			}
			if cl.g.json {
				return cl.emit(r)
			}
			fmt.Fprintln(cl.e.stdout, checkHandleText(cl.style(), r))
			return nil
		}
	},
}

// checkHandleText is check-handle's human result.
func checkHandleText(s style, r *pb.CheckHandleResponse) string {
	b := r.GetBuddy()
	h, who := clean(b.GetHandle()), buddyName(b)+" ("+clean(b.GetKeyId())+")"
	why := clean(strings.TrimPrefix(b.GetHandleError(), "daemon: "))
	because := ""
	if why != "" {
		because = " (" + why + ")"
	}
	switch r.GetResult() {
	case pb.HandleStatus_HANDLE_STATUS_VERIFIED:
		return fmt.Sprintf("%s %s: it proves %s.", h, s.paint(green, "verified"), who)
	case pb.HandleStatus_HANDLE_STATUS_MOVED:
		moved := keyIDOf(b.GetHandleMovedTo())
		return fmt.Sprintf("%s %s: it now proves %s, not %s; %s stays pinned to %s.",
			h, s.paint(yellow, "⚠ moved to "+moved), moved, clean(b.GetKeyId()), buddyName(b), clean(b.GetKeyId()))
	case pb.HandleStatus_HANDLE_STATUS_UNVERIFIED:
		return fmt.Sprintf("%s %s: it no longer proves %s%s.", h, s.paint(yellow, "⚠ unverified"), who, because)
	case pb.HandleStatus_HANDLE_STATUS_UNREACHABLE:
		line := fmt.Sprintf("%s %s%s; its status stays %s", h, s.paint(dim, "unreachable"), because, handleStatusName(b.GetHandleStatus()))
		if t := b.GetHandleNextCheckAt(); t != nil {
			line += ", next check " + fmtTime(t)
		}
		return line + "."
	}
	return h + ": no result"
}

func handleStatusName(st pb.HandleStatus) string {
	switch st {
	case pb.HandleStatus_HANDLE_STATUS_VERIFIED:
		return "verified"
	case pb.HandleStatus_HANDLE_STATUS_MOVED:
		return "moved"
	case pb.HandleStatus_HANDLE_STATUS_UNVERIFIED:
		return "unverified"
	case pb.HandleStatus_HANDLE_STATUS_UNREACHABLE:
		return "unreachable"
	}
	return "unchecked"
}

// handleWarning is "⚠ moved" or "⚠ unverified" for a buddy whose handle
// needs a warning, else "".
func handleWarning(b *pb.Buddy) string {
	if b.GetHandle() == "" {
		return ""
	}
	switch b.GetHandleStatus() {
	case pb.HandleStatus_HANDLE_STATUS_MOVED:
		return "⚠ moved"
	case pb.HandleStatus_HANDLE_STATUS_UNVERIFIED:
		return "⚠ unverified"
	}
	return ""
}

// listHandle is the handle as a buddy list shows it: short, else full.
func listHandle(b *pb.Buddy) string {
	if h := b.GetShortHandle(); h != "" {
		return clean(h)
	}
	return clean(b.GetHandle())
}

// keyIDOf is the key ID of a base32 identity key, for display.
func keyIDOf(key string) string {
	if k, err := identity.ParsePublicKeyString(key); err == nil {
		return k.KeyID()
	}
	if len(key) > 8 {
		key = key[:8] + "…"
	}
	return clean(key)
}
