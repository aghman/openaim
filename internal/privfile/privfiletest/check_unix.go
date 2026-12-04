//go:build !windows

package privfiletest

import (
	"fmt"
	"os"
)

func check(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Mode().Perm() != 0o600 {
		return fmt.Errorf("mode %04o, want 0600", fi.Mode().Perm())
	}
	return nil
}
