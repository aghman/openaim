package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/aghman/openaim/internal/api"
	pb "github.com/aghman/openaim/internal/apipb"
	"github.com/aghman/openaim/internal/daemon"
	"github.com/aghman/openaim/internal/handle"
	"github.com/aghman/openaim/internal/identity"
)

// zone is a fake _openaim TXT zone served by two DoH resolvers on loopback
// (as in internal/api's handle tests).
type zone struct {
	t       *testing.T
	mu      sync.Mutex
	records map[string]*handle.Record
	down    bool // answer every query with HTTP 503
	a, b    *httptest.Server
}

func newZone(t *testing.T) *zone {
	z := &zone{t: t, records: map[string]*handle.Record{}}
	z.a, z.b = httptest.NewTLSServer(z), httptest.NewTLSServer(z)
	t.Cleanup(z.a.Close)
	t.Cleanup(z.b.Close)
	return z
}

func (z *zone) set(h string, signer *identity.Identity) {
	z.t.Helper()
	r, err := handle.NewRecord(signer, h, time.Unix(1767225600, 0), "/dns/inbox.example.com/tcp/4001")
	if err != nil {
		z.t.Fatal(err)
	}
	z.mu.Lock()
	z.records[h] = r
	z.mu.Unlock()
}

func (z *zone) drop(h string) {
	z.mu.Lock()
	delete(z.records, h)
	z.mu.Unlock()
}

func (z *zone) setDown(down bool) {
	z.mu.Lock()
	z.down = down
	z.mu.Unlock()
}

func (z *zone) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var q dnsmessage.Message
	if err := q.Unpack(body); err != nil || len(q.Questions) != 1 {
		http.Error(w, "bad query", http.StatusBadRequest)
		return
	}
	qq := q.Questions[0]
	resp := dnsmessage.Message{Header: dnsmessage.Header{Response: true, RecursionDesired: true, RCode: dnsmessage.RCodeNameError}, Questions: q.Questions}
	name := strings.ToLower(qq.Name.String())
	z.mu.Lock()
	down := z.down
	rec, ok := z.records[strings.TrimSuffix(strings.TrimPrefix(name, "_openaim."), ".")]
	z.mu.Unlock()
	if down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	if ok && qq.Type == dnsmessage.TypeTXT && strings.HasPrefix(name, "_openaim.") {
		resp.RCode = dnsmessage.RCodeSuccess
		resp.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: qq.Name, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.TXTResource{TXT: rec.TXTStrings()},
		}}
	}
	b, _ := resp.Pack()
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(b)
}

func (z *zone) verifier() *handle.Verifier {
	return &handle.Verifier{
		Resolvers: []string{z.a.URL, z.b.URL},
		Client:    z.a.Client(),
		Proof: handle.ProofConfig{LookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return nil, handle.ErrNotFound
		}},
	}
}

// newHandlesH is a daemon that verifies handles against z, with
// example.com as the registry.
func newHandlesH(t *testing.T, z *zone) *h {
	t.Helper()
	dir, me := initDir(t)
	d, err := api.Start(context.Background(), api.Config{Config: daemon.Config{DataDir: dir, Passphrase: testPass, KeystoreParams: fast,
		HandleVerifier: z.verifier(), HandleRegistry: "example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Stop)
	return &h{t: t, dir: dir, me: me, d: d}
}

func TestAddByHandleAndCheckHandle(t *testing.T) {
	t.Parallel()
	z := newZone(t)
	x := newHandlesH(t, z)
	bob, carol, dave, erin := peer(t, 2), peer(t, 3), peer(t, 4), peer(t, 5)
	z.set("bob.example.com", bob)
	z.set("carol.example.com", carol)
	z.set("erin.example.org", erin)

	// A handle argument: verified, pinned, shown short; the key ID printed.
	r := x.ok("add", "@Bob.example.com")
	for _, want := range []string{"Added bob (" + bob.Public().KeyID() + ") to Buddies; pending-out",
		"Handle bob.example.com verified: it proves " + bob.Public().KeyID() + " (" + bob.Public().String() + ")"} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("add by handle lacks %q:\n%s", want, r.stdout)
		}
	}
	m := jsonObj(t, x.ok("--json", "add", "--handle", "carol.example.com", "--petname", "Carol").stdout)
	if m["identity_key"] != carol.Public().String() || m["handle_status"] != "HANDLE_STATUS_VERIFIED" ||
		m["display_name"] != "Carol" || m["short_handle"] != "carol" {
		t.Fatalf("add --handle json %v", m)
	}
	// A bare name is the handle under the registry.
	frank := peer(t, 6)
	z.set("skaterdude99.example.com", frank)
	r = x.ok("add", "skaterdude99")
	if !strings.Contains(r.stdout, "Added skaterdude99 ("+frank.Public().KeyID()+")") ||
		!strings.Contains(r.stdout, "Handle skaterdude99.example.com verified") {
		t.Fatalf("add bare name: %q", r.stdout)
	}
	m = jsonObj(t, x.code(exitError, "--json", "add", "nobody99").stderr)
	if m["code"] != "failed_precondition" || m["reason"] != api.ReasonHandleUnverified ||
		!strings.Contains(m["error"].(string), "nobody99.example.com") {
		t.Fatalf("add unknown bare name json %v", m)
	}
	if m := jsonObj(t, x.ok("--json", "status").stdout); m["handle_registry"] != "example.com" {
		t.Fatalf("status registry %v", m)
	}
	x.ok("remove", "skaterdude99")
	// Outside the registry the handle shows in full.
	if r := x.ok("add", "erin.example.org"); !strings.Contains(r.stdout, "Added erin.example.org (") {
		t.Fatalf("add erin: %q", r.stdout)
	}

	// A key with someone else's handle: added without it, and told why.
	r = x.ok("add", dave.Public().String(), "--handle", "bob.example.com", "--petname", "Dave")
	if !strings.Contains(r.stdout, "Added Dave") || !strings.Contains(r.stderr, "warning: handle bob.example.com was not kept:") ||
		!strings.Contains(r.stderr, "different key") {
		t.Fatalf("claimed handle: %+v", r)
	}
	x.ok("remove", "Dave")
	m = jsonObj(t, x.ok("--json", "add", dave.Public().String(), "--handle", "bob.example.com").stdout)
	if m["handle"] != "" || !strings.Contains(m["handle_error"].(string), "different key") {
		t.Fatalf("claimed handle json %v", m)
	}

	// Handles that don't verify add nothing.
	r = x.code(exitError, "add", "nobody.example.com")
	if !strings.Contains(r.stderr, "does not verify") {
		t.Fatalf("unverified add: %q", r.stderr)
	}
	m = jsonObj(t, x.code(exitError, "--json", "add", "--handle", "nobody.example.com").stderr)
	if m["code"] != "failed_precondition" {
		t.Fatalf("unverified add json %v", m)
	}
	x.code(exitError, "add", "--handle", "not a handle")
	x.code(exitUsage, "add", "@a.example.com", "--handle", "b.example.com")
	x.code(exitUsage, "add")
	// A lookup that can't be done is not "openaimd is not running".
	z.setDown(true)
	r = x.code(exitError, "add", "carol.example.com")
	if strings.Contains(r.stderr, "not running") || !strings.Contains(r.stderr, "lookup failed") {
		t.Fatalf("unreachable add: %q", r.stderr)
	}
	m = jsonObj(t, x.code(exitError, "--json", "add", "carol.example.com").stderr)
	if m["code"] != "unavailable" || m["reason"] != api.ReasonHandleLookupUnavailable {
		t.Fatalf("unreachable add json %v", m)
	}
	z.setDown(false)

	// check-handle: verified.
	r = x.ok("check-handle", "bob")
	if want := "bob.example.com verified: it proves bob (" + bob.Public().KeyID() + ")."; strings.TrimSpace(r.stdout) != want {
		t.Fatalf("check verified: %q, want %q", r.stdout, want)
	}
	m = jsonObj(t, x.ok("--json", "check-handle", "bob").stdout)
	if m["result"] != "HANDLE_STATUS_VERIFIED" {
		t.Fatalf("check json %v", m)
	}
	r = x.code(exitError, "check-handle", dave.Public().KeyID())
	if !strings.Contains(r.stderr, "no handle") {
		t.Fatalf("check without handle: %q", r.stderr)
	}
	x.code(exitNotFound, "check-handle", "nobody")
	x.code(exitUsage, "check-handle")

	// bob's handle moves to carol's key; carol's stops proving anything.
	z.set("bob.example.com", carol)
	z.drop("carol.example.com")
	r = x.ok("check-handle", "bob")
	if !strings.Contains(r.stdout, "bob.example.com ⚠ moved to "+carol.Public().KeyID()) ||
		!strings.Contains(r.stdout, "bob stays pinned to "+bob.Public().KeyID()) {
		t.Fatalf("check moved: %q", r.stdout)
	}
	m = jsonObj(t, x.ok("--json", "check-handle", "bob").stdout)
	if m["result"] != "HANDLE_STATUS_MOVED" || m["buddy"].(map[string]any)["handle_moved_to"] != carol.Public().String() {
		t.Fatalf("check moved json %v", m)
	}
	r = x.ok("check-handle", "Carol")
	if !strings.Contains(r.stdout, "carol.example.com ⚠ unverified: it no longer proves Carol ("+carol.Public().KeyID()+")") {
		t.Fatalf("check unverified: %q", r.stdout)
	}
	// Unreachable keeps the earlier status.
	z.setDown(true)
	r = x.ok("check-handle", "Carol")
	if !strings.Contains(r.stdout, "carol.example.com unreachable") || !strings.Contains(r.stdout, "its status stays unverified") ||
		!strings.Contains(r.stdout, "next check") {
		t.Fatalf("check unreachable: %q", r.stdout)
	}
	m = jsonObj(t, x.ok("--json", "check-handle", "Carol").stdout)
	if m["result"] != "HANDLE_STATUS_UNREACHABLE" || m["buddy"].(map[string]any)["handle_status"] != "HANDLE_STATUS_UNVERIFIED" {
		t.Fatalf("check unreachable json %v", m)
	}
	z.setDown(false)

	// buddies marks both and explains them; status counts them.
	r = x.ok("buddies")
	var bobLine, carolLine string
	for _, l := range strings.Split(r.stdout, "\n") {
		switch {
		case strings.Contains(l, "  bob  "):
			bobLine = l
		case strings.Contains(l, "  Carol  "):
			carolLine = l
		}
	}
	if !strings.Contains(bobLine, "bob ⚠ moved") || !strings.Contains(carolLine, "carol ⚠ unverified") ||
		!strings.Contains(r.stdout, "2 handle warning(s)") ||
		!strings.Contains(r.stdout, "bob.example.com now points to "+carol.Public().KeyID()+"; still pinned to "+bob.Public().KeyID()) ||
		!strings.Contains(r.stdout, "carol.example.com proves nothing now") || !strings.Contains(r.stdout, "erin.example.org") {
		t.Fatalf("buddies:\n%s", r.stdout)
	}
	if strings.Contains(r.stdout, "erin.example.org ⚠") {
		t.Fatalf("erin warned:\n%s", r.stdout)
	}
	if r := x.ok("status"); !strings.Contains(r.stdout, "⚠ 2 buddy handle(s) moved or unverified") {
		t.Fatalf("status:\n%s", r.stdout)
	}
	if m := jsonObj(t, x.ok("--json", "status").stdout); m["handle_warnings"] != float64(2) {
		t.Fatalf("status json warnings %v", m)
	}
	// Fixed: the warnings go.
	z.set("bob.example.com", bob)
	x.ok("check-handle", "bob")
	z.set("carol.example.com", carol)
	x.ok("check-handle", "carol")
	if r := x.ok("status"); strings.Contains(r.stdout, "Warnings") || strings.Contains(r.stdout, "⚠") {
		t.Fatalf("status after fixes:\n%s", r.stdout)
	}
	if r := x.ok("buddies"); strings.Contains(r.stdout, "⚠") {
		t.Fatalf("buddies after fixes:\n%s", r.stdout)
	}
}

func TestLooksLikeHandle(t *testing.T) {
	for s, want := range map[string]bool{
		"alice.example.com": true, "@alice": true, " @Alice.Example.COM ": true,
		"abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst": false, "~k3f9": false,
	} {
		if got := looksLikeHandle(s); got != want {
			t.Errorf("looksLikeHandle(%q) = %v", s, got)
		}
	}
}

func TestSetHandle(t *testing.T) {
	t.Parallel()
	z := newZone(t)
	x := newHandlesH(t, z)
	bob, carol := peer(t, 2), peer(t, 3)
	z.set("bob.example.com", bob)
	z.set("carol.example.com", carol)
	x.ok("add", bob.Public().String(), "--petname", "Bob")

	r := x.ok("set-handle", "Bob", "bob")
	if want := "bob.example.com verified: it proves Bob (" + bob.Public().KeyID() + "); it is now their handle."; strings.TrimSpace(r.stdout) != want {
		t.Fatalf("set-handle: %q, want %q", r.stdout, want)
	}
	if m := jsonObj(t, x.ok("--json", "set-handle", "Bob", "bob.example.com").stdout); m["handle"] != "bob.example.com" ||
		m["handle_status"] != "HANDLE_STATUS_VERIFIED" || m["identity_key"] != bob.Public().String() {
		t.Fatalf("set-handle json %v", m)
	}
	// Someone else's handle is refused, and the pin and handle stay.
	r = x.code(exitError, "set-handle", "Bob", "carol.example.com")
	if !strings.Contains(r.stderr, "different key") || !strings.Contains(r.stderr, "stays pinned to "+bob.Public().KeyID()) {
		t.Fatalf("set-handle to another key: %q", r.stderr)
	}
	if m := jsonObj(t, x.code(exitError, "--json", "set-handle", "Bob", "nobody.example.com").stderr); m["reason"] != api.ReasonHandleUnverified {
		t.Fatalf("set-handle unverified json %v", m)
	}
	if r := x.ok("buddies"); !strings.Contains(r.stdout, "bob") || strings.Contains(r.stdout, "carol") {
		t.Fatalf("buddies after refusal:\n%s", r.stdout)
	}
	r = x.ok("set-handle", "Bob", "--clear")
	if !strings.Contains(r.stdout, "Bob ("+bob.Public().KeyID()+") has no handle now.") {
		t.Fatalf("set-handle --clear: %q", r.stdout)
	}
	x.code(exitUsage, "set-handle", "Bob")
	x.code(exitUsage, "set-handle", "Bob", "")
	x.code(exitUsage, "set-handle", "Bob", "x.example.com", "--clear")
	x.code(exitNotFound, "set-handle", "nobody", "bob.example.com")
}

func TestIsBareLabel(t *testing.T) {
	for s, want := range map[string]bool{
		"skaterdude99": true, "SkaterDude99": true, "a-b": true, " bob ": true,
		"": false, "-bob": false, "bob-": false, "a_b": false, "~k3f9": false, "bob.example.com": false,
		"abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst": false, // key-shaped
	} {
		if got := isBareLabel(s); got != want {
			t.Errorf("isBareLabel(%q) = %v", s, got)
		}
	}
}

func TestFormatHandleWarningEvent(t *testing.T) {
	carol := peer(t, 3)
	b := &pb.Buddy{IdentityKey: "kbob", KeyId: "~kbob", DisplayName: "bob", Handle: "bob.example.com", ShortHandle: "bob",
		HandleStatus: pb.HandleStatus_HANDLE_STATUS_MOVED, HandleMovedTo: carol.Public().String()}
	names := map[string]string{}
	got := formatEvent(style{}, &pb.Event{Time: timestamppb.Now(), Kind: &pb.Event_BuddyHandleWarning{BuddyHandleWarning: b}}, names, "")
	if want := "⚠ handle warning: bob.example.com now points to " + carol.Public().KeyID() + "; bob stays pinned to ~kbob"; !strings.HasSuffix(got, want) {
		t.Fatalf("got %q, want …%q", got, want)
	}
	if names["kbob"] != "bob" {
		t.Fatalf("names %v", names)
	}
	got = formatEvent(style{}, &pb.Event{Time: timestamppb.Now(), Kind: &pb.Event_BuddyChanged{BuddyChanged: b}}, names, "")
	if !strings.Contains(got, "bob (~kbob, , unknown, bob ⚠ moved)") {
		t.Fatalf("changed: %q", got)
	}
}
