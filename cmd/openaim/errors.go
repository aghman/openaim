package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/aghman/openaim/internal/api"
	"github.com/aghman/openaim/internal/prompt"
)

// cliError is a failure with its exit code and a stable kind for --json.
type cliError struct {
	code int
	kind string // e.g. "not_found"; the "code" field of a JSON error
	msg  string
	hint string // a second line for humans, or ""
	// reason is the daemon's ErrorInfo reason (api.Reason*), or "".
	reason string
}

func (e *cliError) Error() string { return e.msg }

func usageErrorf(format string, a ...any) error {
	return &cliError{code: exitUsage, kind: "usage", msg: fmt.Sprintf(format, a...)}
}

// errHelpShown means -h printed the command's help: exit 0, print nothing.
var errHelpShown = errors.New("help shown")

// fail prints err (if any) and returns the exit code.
func (cl *cli) fail(err error) int {
	if err == nil || errors.Is(err, errHelpShown) {
		return exitOK
	}
	var ce *cliError
	switch {
	case errors.As(err, &ce):
	case errors.Is(err, prompt.ErrInterrupted):
		ce = errInterrupted()
	default:
		ce = &cliError{code: exitError, kind: "error", msg: err.Error()}
	}
	prefix := "openaim"
	if cl.cmd != "" {
		prefix += " " + cl.cmd
	}
	if ce.code == exitUsage && ce.hint == "" {
		if cl.cmd != "" {
			ce.hint = fmt.Sprintf(`run "openaim help %s" for usage`, cl.cmd)
		} else {
			ce.hint = `run "openaim help" for usage`
		}
	}
	if cl.g.json {
		obj := map[string]any{"error": ce.msg, "code": ce.kind, "exit_code": ce.code}
		if ce.reason != "" {
			obj["reason"] = ce.reason
		}
		if b, err := marshalJSON(obj); err == nil {
			cl.e.stderr.Write(b)
			return ce.code
		}
	}
	fmt.Fprintf(cl.e.stderr, "%s: %s\n", prefix, clean(ce.msg))
	if ce.hint != "" {
		fmt.Fprintf(cl.e.stderr, "  (%s)\n", clean(ce.hint))
	}
	return ce.code
}

// errInterrupted is Ctrl-C at a prompt or during a call: exit 130, the
// shell's status for SIGINT (openaimd exits the same way).
func errInterrupted() *cliError {
	return &cliError{code: exitInterrupted, kind: "canceled", msg: "canceled"}
}

// rpcErr turns a gRPC error into a cliError with the right exit code. It
// goes by the code and the daemon's ErrorInfo reason (api.ErrorReason),
// never by the message text.
func (cl *cli) rpcErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return errInterrupted()
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	reason := api.ErrorReason(err)
	ce := cl.statusErr(st.Code(), reason, st.Message())
	ce.reason = reason
	return ce
}

func (cl *cli) statusErr(code codes.Code, reason, msg string) *cliError {
	// A daemon from before the "daemon: " prefix was dropped.
	msg = strings.TrimPrefix(msg, "daemon: ")
	switch reason {
	case api.ReasonHandleLookupUnavailable:
		return &cliError{code: exitError, kind: "unavailable", msg: msg, hint: "try again later"}
	case api.ReasonDaemonShuttingDown:
		return &cliError{code: exitNotRunning, kind: "shutting_down", msg: "openaimd is shutting down"}
	}
	switch code {
	case codes.Unavailable:
		if reason != "" {
			return &cliError{code: exitError, kind: "unavailable", msg: msg}
		}
		// gRPC's own: nothing answers on the socket.
		var nr *cliError
		errors.As(cl.notRunning(fmt.Sprintf("nothing answers on %s", cl.sock)), &nr)
		return nr
	case codes.NotFound:
		return &cliError{code: exitNotFound, kind: "not_found", msg: msg, hint: `list buddies with "openaim buddies"`}
	case codes.AlreadyExists:
		return &cliError{code: exitExists, kind: "already_exists", msg: msg}
	case codes.InvalidArgument:
		return &cliError{code: exitError, kind: "invalid_argument", msg: msg}
	case codes.FailedPrecondition:
		return &cliError{code: exitError, kind: "failed_precondition", msg: msg}
	case codes.DeadlineExceeded:
		return &cliError{code: exitError, kind: "timeout",
			msg: fmt.Sprintf("openaimd did not answer within %v", cl.g.timeout), hint: "raise --timeout"}
	case codes.Canceled:
		// The client's context ended: Ctrl-C.
		return errInterrupted()
	}
	return &cliError{code: exitError, kind: strings.ToLower(code.String()), msg: msg}
}
