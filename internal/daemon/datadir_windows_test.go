//go:build windows

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func me(t *testing.T) *windows.SID {
	t.Helper()
	sid, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

func TestOutsiders(t *testing.T) {
	m := me(t).String()
	for _, c := range []struct {
		name string
		sddl string
		want int
	}{
		{"profile default", "O:" + m + "D:P(A;OICI;FA;;;" + m + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", 0},
		{"placeholders", "O:" + m + "D:P(A;;FA;;;" + m + ")(A;OICIIO;FA;;;CO)(A;;FA;;;OW)", 0},
		{"owned by SYSTEM", "O:SYD:P(A;;FA;;;" + m + ")", 0},
		{"owned by Administrators", "O:BAD:P(A;;FA;;;" + m + ")", 0},
		{"deny entry", "O:" + m + "D:P(A;;FA;;;" + m + ")(D;;FA;;;WD)", 0},
		{"synchronize only", "O:" + m + "D:P(A;;FA;;;" + m + ")(A;;0x100000;;;WD)", 0},
		{"users can read", "O:" + m + "D:P(A;;FA;;;" + m + ")(A;OICI;0x1200a9;;;BU)", 1},
		{"everyone", "O:" + m + "D:P(A;;FA;;;" + m + ")(A;;FR;;;WD)", 1},
		{"inherit-only for children", "O:" + m + "D:P(A;;FA;;;" + m + ")(A;OICIIO;FA;;;AU)", 1},
		{"owned by Users", "O:BUD:P(A;;FA;;;" + m + ")", 1},
		{"null DACL", "O:" + m + "D:NO_ACCESS_CONTROL", 1},
		{"no DACL", "O:" + m, 1},
		{"two outsiders", "O:" + m + "D:P(A;;FA;;;" + m + ")(A;;FR;;;BU)(A;;FA;;;WD)", 2},
	} {
		sd, err := windows.SecurityDescriptorFromString(c.sddl)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got, err := outsiders(sd, me(t))
		if err != nil || len(got) != c.want {
			t.Errorf("%s: outsiders %+v %v, want %d", c.name, got, err, c.want)
		}
	}
}

func TestMkdirPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "parent", "openaim")
	if err := mkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	if err := prepareDir(dir); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if ctl, _, err := sd.Control(); err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("control %#x %v, want a protected DACL", ctl, err)
	}
	if owner, _, err := sd.Owner(); err != nil || !owner.Equals(me(t)) {
		t.Fatalf("owner %v %v", owner, err)
	}
	// Files made inside inherit the private ACL.
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fsd, err := windows.GetNamedSecurityInfo(f, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := outsiders(fsd, me(t)); err != nil || len(got) != 0 {
		t.Fatalf("file in the data dir: outsiders %+v %v", got, err)
	}
	// An existing dir is left alone.
	if err := mkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareDirRefusesShared(t *testing.T) {
	m := me(t).String()
	dir := filepath.Join(t.TempDir(), "openaim")
	if err := mkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + m + ")(A;OICI;0x1200a9;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	err = prepareDir(dir)
	if err == nil || !strings.Contains(err.Error(), "accessible by other users") || !strings.Contains(err.Error(), "icacls") {
		t.Fatalf("got %v, want a refusal naming the fix", err)
	}
}

func TestPrepareDirTempDir(t *testing.T) {
	// The temp dir sits in the user's profile, whose default ACL is private.
	if err := prepareDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}
