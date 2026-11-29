package api

import (
	"context"
	"errors"
	"strings"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/aghman/openaim/internal/daemon"
)

// Structured errors (see the proto's "Errors" convention). Every error the
// daemon itself returns carries a google.rpc.ErrorInfo detail with
// ErrorDomain and one of the Reason constants, so clients branch on the
// reason rather than on message text. gRPC's own errors (nothing answers on
// the socket, a deadline) carry none: ErrorReason is "" for them.
const ErrorDomain = "openaim.api.v1"

// Reasons, in ErrorInfo.reason. Stable: clients may switch on them.
const (
	ReasonInvalidArgument = "INVALID_ARGUMENT" // bad input (INVALID_ARGUMENT)
	ReasonAmbiguousBuddy  = "AMBIGUOUS_BUDDY"  // a name matches several buddies (INVALID_ARGUMENT)
	ReasonBuddyNotFound   = "BUDDY_NOT_FOUND"  // NOT_FOUND
	ReasonBuddyExists     = "BUDDY_EXISTS"     // ALREADY_EXISTS
	ReasonBuddyBlocked    = "BUDDY_BLOCKED"    // FAILED_PRECONDITION
	ReasonNotPending      = "NOT_PENDING"      // no request from the buddy to answer (FAILED_PRECONDITION)
	ReasonNotBlocked      = "NOT_BLOCKED"      // FAILED_PRECONDITION
	ReasonNoHandle        = "NO_HANDLE"        // the buddy has no handle (FAILED_PRECONDITION)
	// The handle answered but proves no key, or not the one needed
	// (FAILED_PRECONDITION).
	ReasonHandleUnverified = "HANDLE_UNVERIFIED"
	// The handle lookup couldn't be done (network, resolvers); retrying
	// later may work (UNAVAILABLE).
	ReasonHandleLookupUnavailable = "HANDLE_LOOKUP_UNAVAILABLE"
	ReasonBackupMismatch          = "BACKUP_MISMATCH" // FAILED_PRECONDITION
	ReasonOffline                 = "OFFLINE"         // the daemon runs without a network (FAILED_PRECONDITION)
	// The daemon is stopping; the call or stream was cut short
	// (UNAVAILABLE).
	ReasonDaemonShuttingDown = "DAEMON_SHUTTING_DOWN"
	// An event subscriber fell behind and was cut off (RESOURCE_EXHAUSTED).
	ReasonSubscriberLagged = "SUBSCRIBER_LAGGED"
	ReasonInternal         = "INTERNAL" // anything else (INTERNAL)
)

// apiError is a status error with an ErrorInfo detail.
func apiError(c codes.Code, reason, msg string) error {
	st := status.New(c, msg)
	if ds, err := st.WithDetails(&errdetails.ErrorInfo{Reason: reason, Domain: ErrorDomain}); err == nil {
		st = ds
	}
	return st.Err()
}

// ErrorReason is the ErrorInfo reason the daemon attached to err, or "" if
// err has none (it came from gRPC itself, or isn't a status error).
func ErrorReason(err error) string {
	st, ok := status.FromError(err)
	if !ok {
		return ""
	}
	for _, d := range st.Details() {
		if ei, ok := d.(*errdetails.ErrorInfo); ok && ei.GetDomain() == ErrorDomain {
			return ei.GetReason()
		}
	}
	return ""
}

// errorMap maps daemon errors to codes and reasons, first match wins.
var errorMap = []struct {
	err    error
	code   codes.Code
	reason string
}{
	{daemon.ErrAmbiguous, codes.InvalidArgument, ReasonAmbiguousBuddy},
	{daemon.ErrInvalid, codes.InvalidArgument, ReasonInvalidArgument},
	{daemon.ErrUnknownBuddy, codes.NotFound, ReasonBuddyNotFound},
	{daemon.ErrDuplicate, codes.AlreadyExists, ReasonBuddyExists},
	{daemon.ErrBlocked, codes.FailedPrecondition, ReasonBuddyBlocked},
	{daemon.ErrNoHandle, codes.FailedPrecondition, ReasonNoHandle},
	{daemon.ErrHandleUnverified, codes.FailedPrecondition, ReasonHandleUnverified},
	{daemon.ErrBackupMismatch, codes.FailedPrecondition, ReasonBackupMismatch},
	{daemon.ErrNotPending, codes.FailedPrecondition, ReasonNotPending},
	{daemon.ErrOffline, codes.FailedPrecondition, ReasonOffline},
	{daemon.ErrNotBlocked, codes.FailedPrecondition, ReasonNotBlocked},
	{daemon.ErrHandleUnreachable, codes.Unavailable, ReasonHandleLookupUnavailable},
	{daemon.ErrClosed, codes.Unavailable, ReasonDaemonShuttingDown},
	{daemon.ErrLagged, codes.ResourceExhausted, ReasonSubscriberLagged},
}

// errText is a daemon error's text for clients, without the Go package
// prefix.
func errText(err error) string { return strings.TrimPrefix(err.Error(), "daemon: ") }

// rpcError maps daemon errors to gRPC status codes with an ErrorInfo.
func (s *server) rpcError(method string, err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	for _, m := range errorMap {
		if errors.Is(err, m.err) {
			return apiError(m.code, m.reason, errText(err))
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return status.FromContextError(err).Err()
	}
	s.log.Error("rpc failed", "method", method, "err", err)
	return apiError(codes.Internal, ReasonInternal, errText(err))
}

var (
	errShuttingDown = apiError(codes.Unavailable, ReasonDaemonShuttingDown, "daemon is shutting down")
	errLagged       = apiError(codes.ResourceExhausted, ReasonSubscriberLagged,
		"event subscriber fell behind; resubscribe and reload state")
)
