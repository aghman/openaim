//go:build windows

package api

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestPipeName(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "openaimd.sock")
	a := pipeName(sock)
	if !strings.HasPrefix(a, `\\.\pipe\openaim-`) || len(a) != len(`\\.\pipe\openaim-`)+32 {
		t.Fatalf("pipe name %q", a)
	}
	for _, same := range []string{strings.ToUpper(sock), filepath.Join(dir, "x", "..", "openaimd.sock")} {
		if b := pipeName(same); b != a {
			t.Errorf("%s: pipe %s, want %s", same, b, a)
		}
	}
	if b := pipeName(filepath.Join(t.TempDir(), "openaimd.sock")); b == a {
		t.Errorf("two data dirs share pipe %s", a)
	}
	for _, p := range []string{`\\.\pipe\custom`, `\\.\PIPE\Custom`} {
		if got := pipeName(p); got != p {
			t.Errorf("pipe path %s mapped to %s", p, got)
		}
	}
}

// listenT opens the pipe for a socket path in a temp dir and serves an echo
// on every connection.
func listenT(t *testing.T) (string, net.Listener) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "openaimd.sock")
	l, err := listen(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return path, l
}

func dialT(t *testing.T, path string) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dialContext(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestPipeListenDial(t *testing.T) {
	path, l := listenT(t)
	b, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(b)) != pipeName(path) {
		t.Fatalf("placeholder %q %v, want the pipe name %s", b, err, pipeName(path))
	}
	c := dialT(t, path)
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q %v", buf, err)
	}

	// A second daemon on the same path finds the pipe taken, and leaves the
	// first one's placeholder alone.
	if l2, err := listen(path); !errors.Is(err, ErrSocketInUse) {
		if l2 != nil {
			l2.Close()
		}
		t.Fatalf("second listen: %v, want ErrSocketInUse", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("placeholder gone after a failed listen: %v", err)
	}

	// Closing removes the placeholder, and the pipe is gone.
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("placeholder left behind: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if c, err := dialContext(ctx, path); err == nil {
		c.Close()
		t.Fatal("dialed a closed pipe")
	}
}

func TestPipeStalePlaceholder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "openaimd.sock")
	// A crashed daemon leaves its placeholder behind.
	if err := os.WriteFile(path, []byte("stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if b, _ := os.ReadFile(path); strings.TrimSpace(string(b)) != pipeName(path) {
		t.Fatalf("placeholder %q not rewritten", b)
	}
}

func TestPipeSecurityDescriptor(t *testing.T) {
	path, _ := listenT(t)
	checkPipeSD(t, dialT(t, path))
}

// checkPipeSD fails unless the pipe c is connected to is owned by the
// current user, with a protected DACL whose one entry admits that user.
func checkPipeSD(t *testing.T, c net.Conn) {
	t.Helper()
	h := windows.Handle(c.(interface{ Fd() uintptr }).Fd())
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	me, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	if owner, _, err := sd.Owner(); err != nil || !owner.Equals(me) {
		t.Fatalf("owner %v %v, want %v", owner, err, me)
	}
	if ctl, _, err := sd.Control(); err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("control %#x %v, want a protected DACL", ctl, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 1 {
		t.Fatalf("DACL %+v %v, want one entry", dacl, err)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatal(err)
	}
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !sid.Equals(me) {
		t.Fatalf("ACE type %d for %v, want an allow entry for %v", ace.Header.AceType, sid, me)
	}
}

func TestOwnerIsMe(t *testing.T) {
	me, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	if err := ownerIsMe("p", me, me); err != nil {
		t.Fatal(err)
	}
	sys, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range []*windows.SID{sys, nil} {
		if err := ownerIsMe("p", owner, me); !errors.Is(err, errForeignPipe) {
			t.Errorf("owner %v: got %v, want errForeignPipe", owner, err)
		}
	}
}
