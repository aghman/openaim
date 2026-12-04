//go:build windows

package main

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// checkPrivateFile fails unless only we can read path: on Windows, mode bits
// say nothing about that, so it checks the file's security descriptor is
// owned by the current user and has a protected DACL with one entry, an
// allow for that user.
func checkPrivateFile(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := tu.User.Sid
	if owner, _, err := sd.Owner(); err != nil || owner == nil || !owner.Equals(me) {
		t.Fatalf("%s: owner %v %v, want %v", path, owner, err, me)
	}
	if ctl, _, err := sd.Control(); err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("%s: control %#x %v, want a protected DACL", path, ctl, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 1 {
		t.Fatalf("%s: DACL %+v %v, want one entry (%s)", path, dacl, err, sd)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatal(err)
	}
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !sid.Equals(me) {
		t.Fatalf("%s: ACE type %d for %v, want an allow entry for %v", path, ace.Header.AceType, sid, me)
	}
}
