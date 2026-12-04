//go:build !windows

package privfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/aghman/openaim/internal/privfile/privfiletest"
)

// TestOpenDir: files are 0600 even in a directory anyone may write to,
// where os.WriteFile would leave them as the umask says.
func TestOpenDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "f")
	if err := WriteNew(path, []byte("x")); err != nil {
		t.Fatal(err)
	}
	privfiletest.Check(t, path)
}

// TestSymlink: a symlink at the path counts as a file there, even a
// dangling one, so WriteNew and Create never write through it.
func TestSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteNew(link, []byte("x")); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("WriteNew over a symlink: %v", err)
	}
	if f, err := Create(link); !errors.Is(err, fs.ErrExist) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("Create over a symlink: %v", err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("wrote through the symlink: %v", err)
	}
}
