package main

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/aghman/openaim/internal/apipb"
)

// lookupFake answers LookupBuddy with a fixed response, and GetStatus with
// sessions.
type lookupFake struct {
	pb.UnimplementedDaemonServer
	mu    sync.Mutex
	resp  *pb.LookupBuddyResponse
	asked string
}

func (f *lookupFake) LookupBuddy(_ context.Context, r *pb.LookupBuddyRequest) (*pb.LookupBuddyResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = r.GetBuddy()
	return f.resp, nil
}

func (f *lookupFake) set(r *pb.LookupBuddyResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resp = r
}

func (f *lookupFake) lastAsked() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked
}

func (f *lookupFake) GetStatus(context.Context, *pb.GetStatusRequest) (*pb.Status, error) {
	since := timestamppb.New(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC))
	return &pb.Status{KeyId: "~me00", Network: &pb.NetworkStatus{PeerId: "12D3KooWme", Generation: 1, SessionsUp: 1,
		Sessions: []*pb.SessionInfo{
			{PeerId: "12D3KooWann", Up: true, Path: "relay", Relayed: true, Since: since, BuddyKey: "k", BuddyName: "Ann"},
			{PeerId: "12D3KooWbea", Kept: true, BuddyName: "Bea"},
			{PeerId: "12D3KooWnobody"},
		}}}, nil
}

func (f *lookupFake) GetMetrics(context.Context, *pb.GetMetricsRequest) (*pb.Metrics, error) {
	return &pb.Metrics{}, nil
}

func TestLookupCommand(t *testing.T) {
	t.Parallel()
	ann := &pb.Buddy{KeyId: "~aaaa", DisplayName: "Ann"}
	f := &lookupFake{resp: &pb.LookupBuddyResponse{Buddy: ann, Found: true, PeerId: "12D3KooWann",
		Addrs:    []string{"/dns4/relay.test/tcp/4001/p2p/12D3KooWrelay/p2p-circuit"},
		IssuedAt: timestamppb.New(time.Now()), ExpiresAt: timestamppb.New(time.Now().Add(36 * time.Hour)),
		Day: 697, Seq: 42, DaysTried: []uint32{697, 696}, Took: durationpb.New(120 * time.Millisecond)}}
	sock := serveFake(t, f)

	r := runOpts(context.Background(), opts{}, "--socket", sock, "lookup", "ann")
	if r.code != 0 || f.lastAsked() != "ann" {
		t.Fatalf("lookup: %+v (asked %q)", r, f.lastAsked())
	}
	for _, want := range []string{"Ann (~aaaa): found", "12D3KooWann", "p2p-circuit", "697 (2026-11-29 UTC), seq 42", "120ms"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("lookup output lacks %q:\n%s", want, r.stdout)
		}
	}

	r = runOpts(context.Background(), opts{}, "--socket", sock, "--json", "lookup", "ann")
	if m := jsonObj(t, r.stdout); r.code != 0 || m["found"] != true || m["peer_id"] != "12D3KooWann" {
		t.Fatalf("lookup --json: %+v", r)
	}

	f.set(&pb.LookupBuddyResponse{Buddy: ann, DaysTried: []uint32{697, 696},
		Error:     "rendezvous: no record found: ...",
		DayErrors: []*pb.LookupDayError{{Day: 697, Error: "routing: not found"}, {Day: 696, Error: "routing: not found"}}})
	r = runOpts(context.Background(), opts{}, "--socket", sock, "lookup", "ann")
	if r.code != 0 || !strings.Contains(r.stdout, "no record found (days tried: 697, 696)") ||
		!strings.Contains(r.stdout, "Day 696") || !strings.Contains(r.stdout, "routing: not found") {
		t.Fatalf("lookup, not found: %+v", r)
	}

	if r := runOpts(context.Background(), opts{}, "--socket", sock, "lookup"); r.code != exitUsage {
		t.Errorf("lookup without a buddy: %+v", r)
	}
}

func TestStatusSessions(t *testing.T) {
	t.Parallel()
	sock := serveFake(t, &lookupFake{})
	r := runOpts(context.Background(), opts{}, "--socket", sock, "status", "--verbose")
	if r.code != 0 {
		t.Fatalf("status: %+v", r)
	}
	var sessions []string
	for _, l := range strings.Split(r.stdout, "\n") {
		if strings.HasPrefix(l, "Session") {
			sessions = append(sessions, l)
		}
	}
	if len(sessions) != 3 || !strings.Contains(sessions[0], "Ann  relay since ") || !strings.HasSuffix(sessions[0], "12D3KooWann") ||
		!strings.Contains(sessions[1], "Bea  down, reconnecting  12D3KooWbea") || !strings.Contains(sessions[2], "-  down  12D3KooWnobody") {
		t.Fatalf("sessions:\n%s", strings.Join(sessions, "\n"))
	}
}
