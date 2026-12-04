//go:build windows

package privfile

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// privateFileSDDL is the security descriptor of a file only we may open:
// owned by the current user, with a protected DACL (nothing inherited from
// the directory) granting that user, and nobody else, full access. It is
// the Windows form of mode 0600; mode bits there only set the read-only
// attribute.
func privateFileSDDL() (string, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("current user: %w", err)
	}
	me := tu.User.Sid.String()
	return "O:" + me + "D:P(A;;FA;;;" + me + ")", nil
}

// privateAttrs are the security attributes that give a new file
// privateFileSDDL.
func privateAttrs() (*windows.SecurityAttributes, error) {
	sddl, err := privateFileSDDL()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("security descriptor: %w", err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return sa, nil
}

// createNew creates the file name, which must not exist, open for reading
// and writing, with the security attributes sa. The descriptor is set at
// creation, so the file is never open to others.
func createNew(name string, sa *windows.SecurityAttributes) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), name), nil
}

// Create creates a new file at path, open for reading and writing, with an
// owner-only security descriptor. It fails with an error wrapping
// fs.ErrExist if anything is at path already.
func Create(path string) (*os.File, error) {
	sa, err := privateAttrs()
	if err != nil {
		return nil, err
	}
	f, err := createNew(path, sa)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return f, nil
}

// CreateTemp creates a new temporary file in dir, named as os.CreateTemp
// names them, with an owner-only security descriptor.
func CreateTemp(dir, pattern string) (*os.File, error) {
	sa, err := privateAttrs()
	if err != nil {
		return nil, err
	}
	prefix, suffix := pattern, ""
	if i := strings.LastIndex(pattern, "*"); i >= 0 {
		prefix, suffix = pattern[:i], pattern[i+1:]
	}
	for range 10000 {
		name := filepath.Join(dir, prefix+strconv.FormatUint(uint64(rand.Uint32()), 10)+suffix)
		f, err := createNew(name, sa)
		if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			continue
		}
		if err != nil {
			return nil, &os.PathError{Op: "createtemp", Path: name, Err: err}
		}
		return f, nil
	}
	return nil, &os.PathError{Op: "createtemp", Path: filepath.Join(dir, pattern), Err: os.ErrExist}
}
