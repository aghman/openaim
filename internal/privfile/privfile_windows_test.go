//go:build windows

package privfile

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/aghman/openaim/internal/privfile/privfiletest"
)

// TestSharedDir: in a directory whose ACL lets Everyone read the files made
// in it, files we write still admit only us. Mode 0600 alone would leave
// them readable by Everyone (openaim-nxb.66).
func TestSharedDir(t *testing.T) {
	t.Parallel()
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := tu.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + me + "D:P(A;OICI;FA;;;" + me + ")(A;OICI;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	dir := filepath.Join(t.TempDir(), "shared")
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.CreateDirectory(p, sa); err != nil {
		t.Fatal(err)
	}

	// The directory does what it says: a plain file inherits both entries.
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	psd, err := windows.GetNamedSecurityInfo(plain, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if dacl, _, err := psd.DACL(); err != nil || dacl == nil || dacl.AceCount < 2 {
		t.Fatalf("plain file's DACL %+v %v (%s), want the shared dir's two entries", dacl, err, psd)
	}

	backup := filepath.Join(dir, "backup")
	if err := WriteNew(backup, []byte("seed")); err != nil {
		t.Fatal(err)
	}
	privfiletest.Check(t, backup)
	keystore := filepath.Join(dir, "keystore")
	if err := WriteReplace(keystore, []byte("seed")); err != nil {
		t.Fatal(err)
	}
	if err := WriteReplace(keystore, []byte("seed 2")); err != nil {
		t.Fatal(err)
	}
	privfiletest.Check(t, keystore)
	placeholder := filepath.Join(dir, "placeholder")
	f, err := Create(placeholder)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	privfiletest.Check(t, placeholder)
}
