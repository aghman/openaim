package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"

	"github.com/aghman/openaim/internal/api"
	pb "github.com/aghman/openaim/internal/apipb"
)

// listOnly is a daemon that answers ListBuddies with a fixed list.
type listOnly struct {
	pb.UnimplementedDaemonServer
	buddies []*pb.Buddy
}

func (l *listOnly) ListBuddies(context.Context, *pb.ListBuddiesRequest) (*pb.ListBuddiesResponse, error) {
	return &pb.ListBuddiesResponse{Buddies: l.buddies}, nil
}

func serveFake(t *testing.T, srv pb.DaemonServer) string {
	t.Helper()
	sock := filepath.Join(shortDir(t), "s.sock")
	lis, err := api.Listen(sock) // a pipe on Windows, where Dial looks for one
	if err != nil {
		t.Fatal(err)
	}
	g := grpc.NewServer()
	pb.RegisterDaemonServer(g, srv)
	go g.Serve(lis)
	t.Cleanup(g.Stop)
	return sock
}

func TestBuddiesRoute(t *testing.T) {
	t.Parallel()
	online := &pb.Presence{State: pb.PresenceState_PRESENCE_STATE_ONLINE, Connected: true}
	f := &listOnly{buddies: []*pb.Buddy{
		{KeyId: "~aaaa", DisplayName: "Ann", Group: "Buddies", State: pb.BuddyState_BUDDY_STATE_ACCEPTED, Presence: online, Route: pb.Route_ROUTE_IP_DIRECT},
		{KeyId: "~bbbb", DisplayName: "Bea", Group: "Buddies", State: pb.BuddyState_BUDDY_STATE_ACCEPTED, Presence: online, Route: pb.Route_ROUTE_IP_RELAY},
		{KeyId: "~cccc", DisplayName: "Cy", Group: "Buddies", State: pb.BuddyState_BUDDY_STATE_ACCEPTED, Route: pb.Route_ROUTE_NONE},
	}}
	sock := serveFake(t, f)
	r := runOpts(context.Background(), opts{}, "--socket", sock, "buddies")
	if r.code != 0 {
		t.Fatalf("buddies: %+v", r)
	}
	lines := strings.Split(r.stdout, "\n")
	if !strings.HasSuffix(strings.TrimSpace(lines[0]), "ROUTE") || !strings.HasSuffix(lines[1], "direct") ||
		!strings.HasSuffix(lines[2], "relay") || !strings.HasSuffix(lines[3], "-") {
		t.Fatalf("buddies:\n%s", r.stdout)
	}

	// No session with anyone: no column.
	for _, b := range f.buddies {
		b.Route = pb.Route_ROUTE_NONE
	}
	if r := runOpts(context.Background(), opts{}, "--socket", sock, "buddies"); strings.Contains(r.stdout, "ROUTE") {
		t.Fatalf("buddies without routes:\n%s", r.stdout)
	}
}
