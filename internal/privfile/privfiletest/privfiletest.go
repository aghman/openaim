// Package privfiletest checks, in tests, that a file was written by
// internal/privfile: that only its owner may open it.
package privfiletest

import "testing"

// Check fails t unless only we may open path: on Unix mode 0600; on
// Windows a security descriptor owned by the current user, with a
// protected DACL holding one entry, an allow for that user.
func Check(t testing.TB, path string) {
	t.Helper()
	if err := check(path); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}
