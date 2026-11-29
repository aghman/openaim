//go:build !windows

package daemon

import (
	"fmt"
	"os"
)

// mkdirPrivate creates dir, and any missing parents, with mode 0700.
func mkdirPrivate(dir string) error { return os.MkdirAll(dir, 0o700) }

// checkPrivate refuses a data dir whose mode lets group or others in.
func checkPrivate(dir string, fi os.FileInfo) error {
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("daemon: data dir %s is accessible by other users (mode %04o); run: chmod 700 %q",
			dir, fi.Mode().Perm(), dir)
	}
	return nil
}
