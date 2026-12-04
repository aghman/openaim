package main

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/aghman/openaim/internal/daemon"
	"github.com/aghman/openaim/internal/keystore"
	"github.com/aghman/openaim/internal/privfile/privfiletest"
)

func TestTUINeedsTerminal(t *testing.T) {
	t.Parallel()
	r := runOpts(context.Background(), opts{}, "tui")
	if r.code != exitError || !strings.Contains(r.stderr, "tui needs a terminal") {
		t.Fatalf("tui off a terminal: %+v", r)
	}
	if r := runOpts(context.Background(), opts{}, "tui", "--json"); r.code != exitUsage {
		t.Fatalf("tui --json: %+v", r)
	}
	if r := runOpts(context.Background(), opts{}, "tui", "extra"); r.code != exitUsage {
		t.Fatalf("tui extra: %+v", r)
	}
	if r := runOpts(context.Background(), opts{}, "tui", "--sounds=loud"); r.code != exitUsage || !strings.Contains(r.stderr, "im-only") {
		t.Fatalf("tui --sounds=loud: %+v", r)
	}
	// The flag parses; off a terminal tui stops before anything else.
	if r := runOpts(context.Background(), opts{}, "tui", "--embedded", "--no-keystore-upgrade"); r.code != exitError ||
		!strings.Contains(r.stderr, "tui needs a terminal") {
		t.Fatalf("tui --no-keystore-upgrade: %+v", r)
	}
}

func TestTUINoIdentity(t *testing.T) {
	t.Parallel()
	dir := shortDir(t)
	secret := func(string) ([]byte, error) { return nil, nil }
	r := runOpts(context.Background(), opts{tty: true, secret: secret}, "--data-dir", dir, "tui", "--embedded")
	if r.code != exitNotRunning || !strings.Contains(r.stderr, "openaimd init") {
		t.Fatalf("tui with no identity: %+v", r)
	}
}

// TestEmbeddedKeystoreUpgrade: the embedded daemon re-seals a keystore file
// made under weaker costs than the defaults, as openaimd does, unless
// --no-keystore-upgrade says not to.
func TestEmbeddedKeystoreUpgrade(t *testing.T) {
	t.Parallel()
	dir, _ := initDir(t) // sealed under fast, far below the defaults
	onDisk := func() keystore.Params {
		t.Helper()
		blob, err := os.ReadFile(daemon.PathsFor(dir).Keystore)
		if err != nil {
			t.Fatal(err)
		}
		p, err := keystore.ParamsOf(keystore.MagicKeystore, blob)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	var errb syncBuffer
	e := newEnv(strings.NewReader(""), io.Discard, &errb)
	e.getenv = func(k string) string {
		if k == envPassphrase {
			return string(testPass)
		}
		return ""
	}
	cl := &cli{e: e, g: globals{dataDir: dir}}
	ctx := context.Background()

	d, err := cl.startEmbedded(ctx, dir, "", true)
	if err != nil {
		t.Fatal(err)
	}
	d.Stop()
	if p := onDisk(); p != fast {
		t.Fatalf("with --no-keystore-upgrade the keystore has %+v, want %+v", p, fast)
	}

	d, err = cl.startEmbedded(ctx, dir, "", false)
	if err != nil {
		t.Fatal(err)
	}
	d.Stop()
	if p := onDisk(); p != keystore.DefaultParams {
		t.Fatalf("the embedded daemon left the keystore at %+v, want %+v", p, keystore.DefaultParams)
	}
	privfiletest.Check(t, daemon.PathsFor(dir).Keystore)
}
