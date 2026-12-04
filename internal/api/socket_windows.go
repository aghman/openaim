//go:build windows

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"github.com/aghman/openaim/internal/privfile"
)

// On Windows the API is served on a named pipe, not an AF_UNIX socket. Go's
// AF_UNIX works on Windows 10 and later, but mode bits don't protect the
// socket there, and the data directory's ACL is the only thing standing in
// the way. A named pipe carries its own security descriptor instead:
//
//   - The pipe is \\.\pipe\openaim-<hash>, the hash being the first 16 bytes
//     of SHA-256 over the socket path (absolute, cleaned, lowercased). The
//     default socket path is openaimd.sock in the data dir, so each data dir
//     gets its own pipe. A --socket that is already a pipe name
//     (\\.\pipe\...) is used as given.
//   - Its DACL is protected and has one entry, full access for the current
//     user's SID, and its owner is that SID. Pipes reject remote clients.
//   - The pipe namespace is shared by every user on the machine, so the
//     daemon creates the pipe as its first instance and fails with
//     ErrSocketInUse if anyone already holds the name; and a client, before
//     sending anything, checks that the pipe's owner is its own user, so a
//     pipe squatted by someone else while no daemon runs is refused. Clients
//     connect at the anonymous impersonation level, so a squatter couldn't
//     impersonate them either.
//   - A placeholder file at the socket path, holding the pipe name, exists
//     while the daemon serves and is removed when it stops, so callers that
//     check for the socket file before dialing work unchanged. It holds no
//     secret: the pipe's DACL, not the file, keeps other users out.

const pipePrefix = `\\.\pipe\`

func isPipePath(path string) bool {
	return len(path) >= len(pipePrefix) && strings.EqualFold(path[:len(pipePrefix)], pipePrefix)
}

// pipeName is the named pipe behind a socket path.
func pipeName(path string) string {
	if isPipePath(path) {
		return path
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	// Windows paths compare case-insensitively.
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(path))))
	return pipePrefix + "openaim-" + hex.EncodeToString(sum[:16])
}

// currentUser is the SID of the user this process runs as.
var currentUser = sync.OnceValues(func() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("api: current user: %w", err)
	}
	return tu.User.Sid.Copy()
})

// pipeSDDL is the pipe's security descriptor: owned by the current user,
// and a protected DACL granting that user, and nobody else, full access.
func pipeSDDL() (string, error) {
	me, err := currentUser()
	if err != nil {
		return "", err
	}
	s := me.String()
	return "O:" + s + "D:P(A;;GA;;;" + s + ")", nil
}

// listen opens the API pipe for the socket path.
func listen(path string) (net.Listener, error) {
	name := pipeName(path)
	sddl, err := pipeSDDL()
	if err != nil {
		return nil, err
	}
	l, err := winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: sddl})
	if err != nil {
		// The first instance is created with FILE_CREATE, which fails if the
		// name is taken: another openaimd, or another user's process.
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) ||
			errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, fmt.Errorf("%w: %s (pipe %s)", ErrSocketInUse, path, name)
		}
		return nil, fmt.Errorf("api: %w", err)
	}
	if isPipePath(path) {
		return l, nil
	}
	// We hold the pipe, so whatever is at path was left by a crash.
	if fi, err := os.Lstat(path); err == nil {
		if fi.IsDir() {
			l.Close()
			return nil, fmt.Errorf("api: %s exists and is a directory", path)
		}
		if err := os.Remove(path); err != nil {
			l.Close()
			return nil, fmt.Errorf("api: removing stale socket: %w", err)
		}
	}
	if err := writePlaceholder(path, name); err != nil {
		l.Close()
		return nil, fmt.Errorf("api: %w", err)
	}
	return &pipeListener{Listener: l, placeholder: path}, nil
}

// writePlaceholder creates the file at the socket path, naming the pipe.
// Like the pipe, it admits only us (internal/privfile), wherever --socket
// puts it.
func writePlaceholder(path, name string) error {
	f, err := privfile.Create(path)
	if err != nil {
		return err
	}
	_, err = f.WriteString(name + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// pipeListener removes the placeholder file when it closes, as closing a
// Unix listener removes its socket file.
type pipeListener struct {
	net.Listener
	placeholder string
	once        sync.Once
	err         error
}

func (l *pipeListener) Close() error {
	l.once.Do(func() {
		l.err = l.Listener.Close()
		if err := os.Remove(l.placeholder); err != nil && !errors.Is(err, os.ErrNotExist) && l.err == nil {
			l.err = err
		}
	})
	return l.err
}

// transportAttrs are log attributes naming the transport behind a socket
// path: the pipe, since the file at the path is only a placeholder.
func transportAttrs(path string) []any { return []any{"pipe", pipeName(path)} }

func dialContext(ctx context.Context, path string) (net.Conn, error) {
	name := pipeName(path)
	c, err := winio.DialPipeContext(ctx, name)
	if err != nil {
		return nil, err
	}
	if err := checkPipeOwner(c, name); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// checkPipeOwner refuses a pipe that isn't owned by the current user.
func checkPipeOwner(c net.Conn, name string) error {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return fmt.Errorf("api: pipe %s: no handle to check its owner", name)
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("api: pipe %s: reading its owner: %w", name, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("api: pipe %s: reading its owner: %w", name, err)
	}
	me, err := currentUser()
	if err != nil {
		return err
	}
	return ownerIsMe(name, owner, me)
}

// errForeignPipe means the pipe exists but another user owns it: it is not
// our daemon, and nothing is sent to it.
var errForeignPipe = errors.New("api: pipe is owned by another user")

func ownerIsMe(name string, owner, me *windows.SID) error {
	if owner == nil || !owner.Equals(me) {
		return fmt.Errorf("%w: %s is owned by %v, not %v; refusing to use it", errForeignPipe, name, owner, me)
	}
	return nil
}
