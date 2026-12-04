//go:build windows

package api

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// On Windows mode bits don't keep anyone out, so "owner-only" is checked
// where it lives: the pipe's security descriptor (socket_windows.go) and the
// ACLs of the data dir and its files (internal/daemon/datadir_windows.go).

// checkPrivateSocket fails unless the placeholder at path names the pipe,
// and the pipe admits only us.
func checkPrivateSocket(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(b)); got != pipeName(path) {
		t.Fatalf("placeholder names %q, want the pipe %s", got, pipeName(path))
	}
	checkPrivateFile(t, path)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dialContext(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	checkPipeSD(t, c)
}

// checkPrivateDir fails unless only we (and SYSTEM and Administrators, as
// the daemon's own check allows) can get into dir.
func checkPrivateDir(t *testing.T, dir string) { t.Helper(); checkACL(t, dir) }

// checkPrivateFile fails unless only we (and SYSTEM and Administrators) can
// open path.
func checkPrivateFile(t *testing.T, path string) { t.Helper(); checkACL(t, path) }

// checkACL fails if path's owner, or any account its DACL allows in, is
// someone other than the current user, SYSTEM, Administrators or the
// CREATOR OWNER and OWNER RIGHTS placeholders.
func checkACL(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	me, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	trusted := func(sid *windows.SID, placeholders bool) bool {
		return sid.Equals(me) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
			placeholders && (sid.IsWellKnown(windows.WinCreatorOwnerSid) || sid.IsWellKnown(windows.WinCreatorOwnerRightsSid))
	}
	if owner, _, err := sd.Owner(); err != nil || owner == nil || !trusted(owner, false) {
		t.Fatalf("%s: owner %v %v", path, owner, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("%s: DACL %v %v, want one", path, dacl, err)
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			t.Fatalf("%s: ACE %d has type %d (%s)", path, i, ace.Header.AceType, sd)
		}
		if ace.Mask&^windows.SYNCHRONIZE == 0 {
			continue // grants nothing that matters, as the daemon's check counts it
		}
		if sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)); !trusted(sid, true) {
			t.Fatalf("%s: ACE %d admits %v (%s)", path, i, sid, sd)
		}
	}
}
