//go:build !windows

package privfile

import "os"

// Create creates a new file at path, open for reading and writing, with
// mode 0600 whatever the umask. It fails with an error wrapping
// fs.ErrExist if anything is at path already (a symlink included).
func Create(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	return chmod(f)
}

// CreateTemp creates a new temporary file in dir, named and opened as
// os.CreateTemp does, with mode 0600 whatever the umask.
func CreateTemp(dir, pattern string) (*os.File, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	return chmod(f)
}

// chmod sets f's mode to exactly 0600 (the umask may have taken bits off
// the owner's), removing the file if it can't.
func chmod(f *os.File) (*os.File, error) {
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	return f, nil
}
