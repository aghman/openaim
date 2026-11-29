package api

import (
	"errors"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/aghman/openaim/internal/apipb"
)

func TestErrorReasons(t *testing.T) {
	dir, _ := initDir(t)
	_, c := start(t, dir)
	ctx := ctxT(t)
	bob := peer(t, 2)

	check := func(err error, code codes.Code, reason string) {
		t.Helper()
		wantCode(t, err, code)
		if r := ErrorReason(err); r != reason {
			t.Fatalf("%v: reason %q, want %q", err, r, reason)
		}
		if strings.HasPrefix(status.Convert(err).Message(), "daemon: ") {
			t.Fatalf("message keeps the Go prefix: %v", err)
		}
	}
	_, err := c.RemoveBuddy(ctx, &pb.RemoveBuddyRequest{Buddy: "nobody"})
	check(err, codes.NotFound, ReasonBuddyNotFound)
	_, err = c.AddBuddy(ctx, &pb.AddBuddyRequest{IdentityKey: "not a key"})
	check(err, codes.InvalidArgument, ReasonInvalidArgument)
	// A bare name needs a registry, and this daemon has none.
	_, err = c.AddBuddy(ctx, &pb.AddBuddyRequest{Handle: "skaterdude99"})
	check(err, codes.InvalidArgument, ReasonInvalidArgument)
	if !strings.Contains(status.Convert(err).Message(), "registry") {
		t.Fatalf("bare name without a registry: %v", err)
	}
	if _, err := c.AddBuddy(ctx, &pb.AddBuddyRequest{IdentityKey: bob.Public().String()}); err != nil {
		t.Fatal(err)
	}
	_, err = c.AddBuddy(ctx, &pb.AddBuddyRequest{IdentityKey: bob.Public().String()})
	check(err, codes.AlreadyExists, ReasonBuddyExists)
	_, err = c.CheckHandle(ctx, &pb.CheckHandleRequest{Buddy: bob.Public().String()})
	check(err, codes.FailedPrecondition, ReasonNoHandle)
	_, err = c.UnblockBuddy(ctx, &pb.UnblockBuddyRequest{Buddy: bob.Public().String()})
	check(err, codes.FailedPrecondition, ReasonNotBlocked)
	_, err = c.SetPresence(ctx, &pb.SetPresenceRequest{})
	check(err, codes.InvalidArgument, ReasonInvalidArgument)
	st, err := c.GetStatus(ctx, &pb.GetStatusRequest{})
	if err != nil || st.GetHandleRegistry() != "" || st.GetHandleWarnings() != 0 {
		t.Fatalf("status %v %v", st, err)
	}

	// Errors that aren't the daemon's have no reason.
	if r := ErrorReason(status.Error(codes.Unavailable, "connection refused")); r != "" {
		t.Fatalf("plain status: %q", r)
	}
	if r := ErrorReason(errors.New("x")); r != "" {
		t.Fatalf("plain error: %q", r)
	}
}
