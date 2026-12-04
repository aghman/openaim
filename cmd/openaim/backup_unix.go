//go:build !windows

package main

import "os"

// createPrivateTemp creates a new temporary file in dir, as os.CreateTemp
// does, readable and writable only by us: mode 0600, whatever the umask.
func createPrivateTemp(dir, pattern string) (*os.File, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	return f, nil
}
