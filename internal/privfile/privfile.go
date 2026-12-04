// Package privfile writes files that only their owner may open: identity
// backups, the keystore, private keys.
//
// "Only the owner" is per platform. On Unix it is mode 0600, whatever the
// umask. On Windows mode bits only set the read-only attribute, so a file
// gets a security descriptor instead, at creation: owned by the current
// user, with a protected DACL (nothing inherited from the directory)
// granting that user, and nobody else, full access. Either way the file is
// never open to others, not even for a moment, and a hard link or a rename
// keeps its permissions.
//
// WriteNew and WriteReplace write atomically: a temporary file in the same
// directory is written and synced, then linked or renamed into place, so a
// crash never leaves half a file.
package privfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// WriteNew writes data to path, which must not exist: an error wrapping
// fs.ErrExist says it does. An existing file is never replaced, even one
// created while we were writing, except on a filesystem without hard links,
// where only the check before writing guards against that.
func WriteNew(path string, data []byte) error {
	return write(path, data, false)
}

// WriteReplace writes data to path, replacing any file there atomically.
func WriteReplace(path string, data []byte) error {
	return write(path, data, true)
}

func existErr(path string) error {
	return &fs.PathError{Op: "create", Path: path, Err: fs.ErrExist}
}

func write(path string, data []byte, replace bool) error {
	if !replace {
		if _, err := os.Lstat(path); err == nil {
			return existErr(path)
		}
	}
	dir := filepath.Dir(path)
	f, err := CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a rename; drops the extra name after a link
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if replace {
		err = os.Rename(tmp, path)
	} else if err = os.Link(tmp, path); err != nil {
		if _, serr := os.Lstat(path); serr == nil || errors.Is(err, fs.ErrExist) {
			return existErr(path)
		}
		// No hard links here (some filesystems): the check above has to do.
		err = os.Rename(tmp, path)
	}
	if err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync() // best effort: make the new name durable
		d.Close()
	}
	return nil
}
