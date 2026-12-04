//go:build !windows

package main

import (
	"os"
	"testing"
)

// checkPrivateFile fails unless only we can read path: mode 0600.
func checkPrivateFile(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("%s: mode %04o, want 0600", path, fi.Mode().Perm())
	}
}
