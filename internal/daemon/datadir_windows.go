//go:build windows

package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// On Windows mode bits mean little, so the data directory's owner-only rule
// (0700 on Unix) is checked against its security descriptor instead.
//
// The accounts trusted besides the current user are SYSTEM and the
// Administrators group, which can take any file anyway (like root on Unix),
// and the CREATOR OWNER and OWNER RIGHTS placeholders, which only ever stand
// for the owner. %AppData% and the temp dir, under the user's profile, admit
// exactly these by default. Any other account with an allow entry (Users,
// Everyone, Authenticated Users, another person), a missing or null DACL,
// or an owner outside the trusted set, and the data dir is refused.

// currentUser is the SID of the user this process runs as.
var currentUser = sync.OnceValues(func() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("current user: %w", err)
	}
	return tu.User.Sid.Copy()
})

// privateDirSDDL is the security descriptor of a data dir we create: owned
// by the current user, with a protected DACL (nothing inherited from the
// parent) that the files inside inherit.
func privateDirSDDL(me *windows.SID) string {
	s := me.String()
	return "O:" + s + "D:P(A;OICI;FA;;;" + s + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
}

// mkdirPrivate creates dir, if it doesn't exist, with an owner-only ACL.
// Missing parents are created normally. An existing dir is left as it is,
// for checkPrivate to judge, as MkdirAll leaves an existing dir's mode.
func mkdirPrivate(dir string) error {
	if _, err := os.Stat(dir); err == nil || !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	me, err := currentUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(privateDirSDDL(me))
	if err != nil {
		return fmt.Errorf("security descriptor: %w", err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(p, sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return &os.PathError{Op: "mkdir", Path: dir, Err: err}
	}
	return nil
}

// checkPrivate refuses a data dir that accounts other than the current user
// (and the trusted ones above) can get into.
func checkPrivate(dir string, _ os.FileInfo) error {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("daemon: data dir %s: reading its ACL: %w", dir, err)
	}
	me, err := currentUser()
	if err != nil {
		return fmt.Errorf("daemon: data dir %s: %w", dir, err)
	}
	others, err := outsiders(sd, me)
	if err != nil {
		return fmt.Errorf("daemon: data dir %s: %w", dir, err)
	}
	if len(others) == 0 {
		return nil
	}
	fix := fmt.Sprintf(`icacls %q /inheritance:r /grant:r "*%s:(OI)(CI)F"`, dir, me)
	for _, o := range others {
		if o.sid != "" {
			fix += ` /remove "*` + o.sid + `"`
		}
	}
	names := make([]string, len(others))
	for i, o := range others {
		names[i] = o.what
	}
	return fmt.Errorf("daemon: data dir %s is accessible by other users (%s); run: %s",
		dir, strings.Join(names, ", "), fix)
}

// outsider is an account, other than the trusted ones, that can get into a
// directory. sid is empty when there's no single account to name (a null
// DACL, an entry we can't read).
type outsider struct {
	what string
	sid  string
}

// ACE types beyond the two x/sys/windows names
// (https://learn.microsoft.com/en-us/windows/win32/secauthz/ace).
const (
	accessDeniedObjectACE      = 6
	accessAllowedCallbackACE   = 9
	accessDeniedCallbackACE    = 10
	accessDeniedCallbackObjACE = 12
)

// outsiders lists who, besides the current user and the trusted accounts,
// owns sd or is granted access by its DACL. Deny entries are skipped: they
// only take access away. Inherit-only entries count, since the files we
// create in the directory inherit them.
func outsiders(sd *windows.SECURITY_DESCRIPTOR, me *windows.SID) ([]outsider, error) {
	var out []outsider
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, fmt.Errorf("reading the owner: %w", err)
	}
	if owner == nil || !trustedOwner(owner, me) {
		out = append(out, outsider{what: "owner " + account(owner)})
	}
	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || (err == nil && dacl == nil) {
		// No DACL, or a null one: everyone has full access.
		return append(out, outsider{what: "everyone (no DACL)"}), nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the DACL: %w", err)
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return nil, fmt.Errorf("reading ACE %d: %w", i, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE, accessDeniedObjectACE, accessDeniedCallbackACE, accessDeniedCallbackObjACE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE, accessAllowedCallbackACE:
			// Same layout up to the SID; a callback ACE's condition only
			// narrows it, so it counts as if unconditional.
		default:
			// Object ACEs (Active Directory) and anything newer: we can't
			// tell who they admit, so they count against the dir.
			out = append(out, outsider{what: fmt.Sprintf("an ACE of type %d", ace.Header.AceType)})
			continue
		}
		if ace.Mask&^windows.SYNCHRONIZE == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if trustedACE(sid, me) {
			continue
		}
		out = append(out, outsider{what: account(sid), sid: sid.String()})
	}
	return out, nil
}

func trustedOwner(sid, me *windows.SID) bool {
	return sid.Equals(me) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

func trustedACE(sid, me *windows.SID) bool {
	return trustedOwner(sid, me) || sid.IsWellKnown(windows.WinCreatorOwnerSid) || sid.IsWellKnown(windows.WinCreatorOwnerRightsSid)
}

// account names a SID for messages: DOMAIN\name when it resolves, the SID
// string otherwise.
func account(sid *windows.SID) string {
	if sid == nil {
		return "(none)"
	}
	name, domain, _, err := sid.LookupAccount("")
	switch {
	case err != nil || name == "":
		return sid.String()
	case domain == "":
		return name
	}
	return domain + `\` + name
}
