//go:build windows

package privfiletest

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// check: on Windows mode bits say nothing about who may open a file, so it
// checks the file's security descriptor.
func check(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	me := tu.User.Sid
	if owner, _, err := sd.Owner(); err != nil || owner == nil || !owner.Equals(me) {
		return fmt.Errorf("owner %v %v, want %v", owner, err, me)
	}
	if ctl, _, err := sd.Control(); err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("control %#x %v, want a protected DACL", ctl, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 1 {
		return fmt.Errorf("DACL %+v %v, want one entry (%s)", dacl, err, sd)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		return err
	}
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !sid.Equals(me) {
		return fmt.Errorf("ACE type %d for %v, want an allow entry for %v", ace.Header.AceType, sid, me)
	}
	return nil
}
