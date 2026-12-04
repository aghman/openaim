package ip

import (
	"path/filepath"
	"testing"

	"github.com/aghman/openaim/internal/privfile/privfiletest"
)

// TestLoadOrCreateKey: the key is made once, readable only by us, and the
// same key comes back after.
func TestLoadOrCreateKey(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "network.key")
	k1, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	privfiletest.Check(t, path)
	k2, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !k1.Equals(k2) {
		t.Fatal("a second load made another key")
	}
}
