//go:build !windows

package api

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"
)

// maxSocketPath is the longest Unix socket path that binds everywhere we run
// (sun_path is 104 bytes on macOS and the BSDs, 108 on Linux, NUL included).
const maxSocketPath = 103

// listen opens the API socket at path, readable and writable only by us.
//
// A socket file left by a crash is removed first. The data directory's lock
// already keeps out a second daemon on the same directory; the dial check
// also catches a daemon on another directory pointed at the same socket.
func listen(path string) (net.Listener, error) {
	if len(path) > maxSocketPath {
		return nil, fmt.Errorf("api: socket path %q is %d bytes, over the %d-byte limit for Unix sockets; use a shorter data dir or --socket",
			path, len(path), maxSocketPath)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("api: %s exists and is not a socket", path)
		}
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("%w: %s", ErrSocketInUse, path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("api: removing stale socket: %w", err)
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("api: %w", err)
	}
	// The socket is created with the umask's mode; tighten it at once. The
	// data directory is 0700, so nobody else can reach it in between.
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, fmt.Errorf("api: %w", err)
	}
	return l, nil
}

// transportAttrs are log attributes naming the transport behind a socket
// path, beyond the path itself: none here, the socket is the path.
func transportAttrs(string) []any { return nil }

func dialContext(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}
