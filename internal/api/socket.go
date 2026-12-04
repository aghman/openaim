package api

import (
	"context"
	"errors"
	"net"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// The API transport is local and owner-only on every platform; the rest of
// the package doesn't care which one it is.
//
//   - Unix (socket_unix.go): an AF_UNIX socket at the socket path, mode 0600,
//     inside the 0700 data directory.
//   - Windows (socket_windows.go): a named pipe whose name is derived from
//     the socket path, with a DACL that admits only the current user. A small
//     placeholder file at the socket path names the pipe, so "is there a
//     socket?" checks work the same everywhere.
//
// listen(path) opens the transport for the daemon (Listen exports it) and
// dialContext(ctx, path) connects a client to it (Dial wraps it for gRPC).

// ErrSocketInUse means something already answers on the socket path.
var ErrSocketInUse = errors.New("api: socket is in use by another process")

// Listen opens the API transport for a socket path, as the daemon does: an
// owner-only Unix socket at the path, or on Windows the named pipe behind
// it. Whatever serves the API on it, the daemon or a test's fake, is then
// reachable with Dial(socketPath) on every platform.
func Listen(socketPath string) (net.Listener, error) { return listen(socketPath) }

// Dial connects to a daemon's API socket (on Windows, the named pipe behind
// it). The connection is lazy: errors show up on the first call.
func Dial(socketPath string, opts ...grpc.DialOption) (*grpc.ClientConn, error) {
	opts = append([]grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()), // an owner-only local transport; see api.proto
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return dialContext(ctx, socketPath)
		}),
	}, opts...)
	return grpc.NewClient("passthrough:///openaimd", opts...)
}
