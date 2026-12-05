package main

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	pb "github.com/aghman/openaim/internal/apipb"
)

// startWatch runs openaim with args (a watch) in the background, and
// waits until it is subscribed.
func startWatch(t *testing.T, x *h, jsonMode bool, args ...string) (out, errb *syncBuffer, done chan int) {
	t.Helper()
	out, errb = &syncBuffer{}, &syncBuffer{}
	e := newEnv(strings.NewReader(""), out, errb)
	e.getenv = func(string) string { return "" }
	done = make(chan int, 1)
	go func() { done <- e.run(context.Background(), append([]string{"--data-dir", x.dir}, args...)) }()
	waitFor(t, func() bool {
		select {
		case code := <-done:
			done <- code
			return true
		default:
		}
		if jsonMode {
			return strings.Contains(out.String(), `"ready":{}`)
		}
		return strings.Contains(errb.String(), "Watching")
	})
	return out, errb, done
}

func exitOf(t *testing.T, done chan int) int {
	t.Helper()
	select {
	case code := <-done:
		return code
	case <-time.After(10 * time.Second):
		t.Fatal("watch did not exit")
	}
	return -1
}

// watch --json carries buddy_changed's route as the Buddy's route field.
func TestWatchJSONBuddyChangedRoute(t *testing.T) {
	t.Parallel()
	ev := &pb.Event{Kind: &pb.Event_BuddyChanged{BuddyChanged: &pb.Buddy{IdentityKey: "kbob", Route: pb.Route_ROUTE_IP_RELAY}}}
	b, err := marshalJSON(ev)
	if err != nil {
		t.Fatal(err)
	}
	m := jsonObj(t, string(b))
	if bc, _ := m["buddy_changed"].(map[string]any); bc["route"] != "ROUTE_IP_RELAY" {
		t.Fatalf("buddy_changed JSON %s", b)
	}
}

func TestWatchUntil(t *testing.T) {
	t.Parallel()
	x := newH(t)
	bob := peer(t, 2)
	x.ok("add", bob.Public().String(), "--petname", "Bob")

	// --json: ready, then only the kind asked for, until --count of them.
	out, errb, done := startWatch(t, x, true, "watch", "--json", "--until", "message_queued", "--count", "2")
	x.ok("away", "brb") // presence_changed: not printed, not counted
	x.ok("send", "Bob", "one")
	x.ok("send", "Bob", "two")
	if code := exitOf(t, done); code != 0 {
		t.Fatalf("watch --until exited %d: %s", code, errb.String())
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("watch --until lines:\n%s", out.String())
	}
	for i, key := range []string{"ready", "message_queued", "message_queued"} {
		if _, ok := jsonObj(t, lines[i]+"\n")[key]; !ok {
			t.Fatalf("line %d is not %s: %s", i, key, lines[i])
		}
	}
	if !strings.Contains(lines[2], `"text":"two"`) {
		t.Fatalf("last line %s", lines[2])
	}

	// Human, count defaulting to 1.
	out, errb, done = startWatch(t, x, false, "watch", "--until", "presence_changed")
	x.ok("send", "Bob", "not this")
	x.ok("back")
	if code := exitOf(t, done); code != 0 {
		t.Fatalf("human watch --until exited %d: %s", code, errb.String())
	}
	if got := strings.TrimSpace(out.String()); !strings.HasSuffix(got, "presence: online") || strings.Contains(got, "\n") {
		t.Fatalf("human watch --until: %q", got)
	}

	// --count alone: any events.
	out, errb, done = startWatch(t, x, true, "watch", "--json", "--count", "1")
	x.ok("send", "Bob", "anything")
	if code := exitOf(t, done); code != 0 || strings.Count(out.String(), "\n") != 2 {
		t.Fatalf("watch --count exited %d:\n%s%s", code, out.String(), errb.String())
	}

	// Timeout: exit 1, and say what was seen.
	r := x.code(exitError, "watch", "--until", "buddy_request", "--timeout", "300ms")
	if !strings.Contains(r.stderr, "saw 0 of 1 buddy_request event(s) within 300ms") {
		t.Fatalf("timeout: %q", r.stderr)
	}
	m := jsonObj(t, x.code(exitError, "--json", "watch", "--count", "5", "--timeout", "200ms").stderr)
	if m["code"] != "timeout" {
		t.Fatalf("timeout json %v", m)
	}

	x.code(exitUsage, "watch", "--until", "ready")
	r = x.code(exitUsage, "watch", "--until", "nonsense")
	if !strings.Contains(r.stderr, "message_updated") {
		t.Fatalf("unknown kind: %q", r.stderr)
	}
	x.code(exitUsage, "watch", "--count", "-1")

	// The daemon stopping first is a failure too.
	_, errb, done = startWatch(t, x, false, "watch", "--until", "buddy_request", "--timeout", "0")
	x.ok("shutdown")
	if code := exitOf(t, done); code != exitError || !strings.Contains(errb.String(), "openaimd shut down after 0 of 1 buddy_request event(s)") {
		t.Fatalf("watch --until on shutdown exited %d: %s", code, errb.String())
	}
}

func TestEventKinds(t *testing.T) {
	kinds := eventKinds()
	for _, k := range []string{"message_updated", "message_received", "buddy_request", "buddy_handle_warning", "buddy_presence"} {
		if !slices.Contains(kinds, k) {
			t.Errorf("kinds lack %s: %v", k, kinds)
		}
	}
	if slices.Contains(kinds, "ready") {
		t.Error("ready is a kind")
	}
	ev := &pb.Event{Kind: &pb.Event_MessageUpdated{MessageUpdated: &pb.MessageUpdate{}}}
	if eventKind(ev) != "message_updated" || eventKind(&pb.Event{}) != "" {
		t.Errorf("eventKind %q", eventKind(ev))
	}
}

func TestStatusNetworkLine(t *testing.T) {
	t.Parallel()
	x := newH(t)
	// The test daemon runs without the IP transport.
	r := x.ok("status")
	if !strings.Contains(r.stdout, "Network   offline") {
		t.Fatalf("status:\n%s", r.stdout)
	}
	if m := jsonObj(t, x.ok("--json", "status").stdout); m["network"] != nil {
		t.Fatalf("status json network %v", m["network"])
	}

	for _, c := range []struct {
		n    *pb.NetworkStatus
		want string
	}{
		{nil, "offline (openaimd run --offline)"},
		{&pb.NetworkStatus{RelayAddrs: []string{"/p2p/x/p2p-circuit/p2p/y"}, SessionsUp: 3, DhtRoutingTable: 12},
			"online via relay, 3 sessions, DHT 12 peers"},
		{&pb.NetworkStatus{Relays: []*pb.RelayStatus{{PeerId: "r", Reserved: true}}, SessionsUp: 1, DhtRoutingTable: 1},
			"online via relay, 1 session, DHT 1 peer"},
		{&pb.NetworkStatus{SessionsUp: 0, DhtRoutingTable: 4}, "online, no relay reservation (buddies can't reach us first), 0 sessions, DHT 4 peers"},
		{&pb.NetworkStatus{Relays: []*pb.RelayStatus{{PeerId: "r", LastError: "refused"}}}, "connecting (no peers yet), 0 sessions, DHT 0 peers"},
		{&pb.NetworkStatus{Public: true, DhtRoutingTable: 40}, "online as a public relay and bootstrap node, 0 sessions, DHT 40 peers"},
	} {
		if got := networkSummary(c.n, nil).text; got != c.want {
			t.Errorf("networkSummary(%v) = %q, want %q", c.n, got, c.want)
		}
	}
	if got := networkSummary(nil, &pb.RadioStatus{Spec: "/dev/ttyUSB0"}).text; got != "IP off, radio only (openaimd run --no-ip)" {
		t.Errorf("radio-only network line %q", got)
	}

	// The verbose rows come under the summary line.
	tb := &table{}
	label := func(l string) cell { return cell{text: l} }
	n := &pb.NetworkStatus{PeerId: "12D3Koo\x1bW", Generation: 2, RelayAddrs: []string{"a"}, SessionsUp: 3, DhtRoutingTable: 12,
		Relays: []*pb.RelayStatus{{PeerId: "relay1", Reserved: true}}, ContactHint: "/dns4/r/p2p-circuit"}
	tb.row(label("Network"), networkSummary(n, nil))
	networkRows(tb, label, n)
	var b strings.Builder
	tb.write(&b, style{})
	got := b.String()
	for _, want := range []string{"Network  online via relay, 3 sessions, DHT 12 peers", "Peer     12D3Koo\uFFFDW (generation 2)",
		"Relay    relay1  reserved", "Contact  /dns4/r/p2p-circuit"} {
		if !strings.Contains(got, want) {
			t.Fatalf("verbose network lacks %q:\n%s", want, got)
		}
	}
}

func TestStatusRadio(t *testing.T) {
	t.Parallel()
	if got := radioSummary(&pb.RadioStatus{Spec: "/dev/ttyUSB0", LastError: "no such file"}).text; got !=
		"disconnected, reconnecting (/dev/ttyUSB0): no such file" {
		t.Errorf("down: %q", got)
	}
	r := &pb.RadioStatus{Spec: "tcp:radio.local", Connected: true, Node: 0xa1b2c3d4, Region: "US", ModemPreset: "LONG_FAST",
		HasTelemetry: true, ChannelUtilization: 12.4, AirUtilTx: 1.5, Channel: true, ChannelIndex: 1, ChannelCreated: true,
		Nodes: 7, HopLimit: 3, FramesIn: 4, FramesOut: 5,
		Warnings: []*pb.RadioWarning{{Code: "channel-mqtt-uplink", Message: "uplink\x1b on"}},
		Airtime: &pb.AirtimeStatus{DutyCyclePercent: 10, Budget: durationpb.New(6 * time.Minute),
			Used: durationpb.New(30 * time.Second), Classes: []*pb.AirtimeClass{{Name: "im", Queued: 2}, {Name: "ack"}}}}
	if got := radioSummary(r).text; got != "connected, node !a1b2c3d4, US LONG_FAST, channel 12% busy" {
		t.Errorf("up: %q", got)
	}
	tb := &table{}
	label := func(l string) cell { return cell{text: l} }
	radioRows(tb, label, r)
	var b strings.Builder
	tb.write(&b, style{})
	for _, want := range []string{"tcp:radio.local, 0 connection(s), up since", "OpenAIM in slot 1 (created by openaimd)",
		"hop limit 3, 7 node(s) in its NodeDB, channel 12.4% busy, own TX 1.5%", "4 in, 5 out",
		"30s of 6m0s used this hour (10% duty cycle), queued: 2 im"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("radio rows lack %q:\n%s", want, b.String())
		}
	}

	// History shows the route, and that a long IM is IP-only.
	s := style{}
	m := &pb.Message{Direction: pb.Direction_DIRECTION_OUTGOING, Text: "hi", Delivery: pb.DeliveryState_DELIVERY_STATE_ACKED, Route: "mesh"}
	if got := formatMessage(s, m, nil); !strings.HasSuffix(got, "[delivered via radio]") {
		t.Errorf("mesh message %q", got)
	}
	m = &pb.Message{Direction: pb.Direction_DIRECTION_OUTGOING, Text: "long", Delivery: pb.DeliveryState_DELIVERY_STATE_QUEUED, IpOnly: true}
	if got := formatMessage(s, m, nil); !strings.HasSuffix(got, "[queued, IP only]") {
		t.Errorf("IP-only message %q", got)
	}
	ev := &pb.Event{Kind: &pb.Event_MessageUpdated{MessageUpdated: &pb.MessageUpdate{BuddyKey: "k", MsgId: "m",
		Delivery: pb.DeliveryState_DELIVERY_STATE_QUEUED, Waiting: "ip-only"}}}
	if got := formatEvent(s, ev, map[string]string{"k": "Bob"}, ""); !strings.Contains(got, "IM to Bob waiting: too long for the radio") {
		t.Errorf("waiting %q", got)
	}
}
