package privfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aghman/openaim/internal/privfile/privfiletest"
)

// onlyFile fails unless dir holds just name: no temporary files left over.
func onlyFile(t *testing.T, dir, name string) {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 1 || es[0].Name() != name {
		var names []string
		for _, e := range es {
			names = append(names, e.Name())
		}
		t.Fatalf("%s holds %q, want just %q", dir, names, name)
	}
}

func readString(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestWriteNew(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "backup")
	if err := WriteNew(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	privfiletest.Check(t, path)
	if got := readString(t, path); got != "secret" {
		t.Fatalf("wrote %q", got)
	}
	onlyFile(t, dir, "backup")

	// Never over an existing file.
	if err := WriteNew(path, []byte("other")); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("WriteNew over a file: %v", err)
	}
	if got := readString(t, path); got != "secret" {
		t.Fatalf("existing file now holds %q", got)
	}
	onlyFile(t, dir, "backup")

	if err := WriteNew(filepath.Join(dir, "missing", "f"), nil); err == nil || errors.Is(err, fs.ErrExist) {
		t.Fatalf("WriteNew in a missing dir: %v", err)
	}
}

func TestWriteReplace(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "keystore")
	if err := WriteReplace(path, []byte("one")); err != nil {
		t.Fatal(err)
	}
	privfiletest.Check(t, path)
	// A file anyone may read is replaced by an owner-only one.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("open"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteReplace(path, []byte("two")); err != nil {
		t.Fatal(err)
	}
	privfiletest.Check(t, path)
	if got := readString(t, path); got != "two" {
		t.Fatalf("wrote %q", got)
	}
	onlyFile(t, dir, "keystore")
}

func TestCreate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "placeholder")
	f, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("name\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	privfiletest.Check(t, path)
	if f, err := Create(path); !errors.Is(err, fs.ErrExist) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("Create over a file: %v", err)
	}
	if got := readString(t, path); got != "name\n" {
		t.Fatalf("existing file now holds %q", got)
	}
}

func TestCreateTemp(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	seen := map[string]bool{}
	for range 3 {
		f, err := CreateTemp(dir, ".x.tmp*.part")
		if err != nil {
			t.Fatal(err)
		}
		name := f.Name()
		f.Close()
		base := filepath.Base(name)
		if filepath.Dir(name) != dir || !strings.HasPrefix(base, ".x.tmp") || !strings.HasSuffix(base, ".part") || seen[name] {
			t.Fatalf("temp file %s", name)
		}
		seen[name] = true
		privfiletest.Check(t, name)
	}
}
