package prompt

import (
	"bytes"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestWaitLine(t *testing.T) {
	t.Parallel()
	var restored atomic.Bool
	b, err := wait(func() ([]byte, error) { return []byte("hunter2"), nil }, func() { restored.Store(true) }, make(chan os.Signal))
	if err != nil || string(b) != "hunter2" {
		t.Fatalf("wait = %q, %v", b, err)
	}
	if restored.Load() {
		t.Fatal("restored the terminal after a normal read (ReadPassword does that itself)")
	}
	boom := errors.New("boom")
	if _, err := wait(func() ([]byte, error) { return nil, boom }, func() {}, make(chan os.Signal)); err != boom {
		t.Fatalf("read error = %v", err)
	}
}

// Ctrl-C while the read is blocked (no Enter yet) returns at once, after
// restoring the terminal.
func TestWaitInterrupted(t *testing.T) {
	t.Parallel()
	block := make(chan struct{})
	defer close(block) // lets the abandoned read finish
	var restored atomic.Bool
	read := func() ([]byte, error) {
		<-block
		return []byte("late"), nil
	}
	sig := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() {
		b, err := wait(read, func() { restored.Store(true) }, sig)
		if b != nil {
			err = errors.New("got a line: " + string(b))
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("returned before the signal: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	sig <- os.Interrupt
	select {
	case err := <-done:
		if !errors.Is(err, ErrInterrupted) {
			t.Fatalf("err = %v, want ErrInterrupted", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for Enter after Ctrl-C")
	}
	if !restored.Load() {
		t.Fatal("terminal not restored")
	}
}

func TestSecretNotATerminal(t *testing.T) {
	t.Parallel()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	var out bytes.Buffer
	if _, err := Secret(int(r.Fd()), &out, "Passphrase: "); err == nil {
		t.Fatal("Secret read from a pipe")
	}
	if out.Len() != 0 {
		t.Fatalf("prompted off a terminal: %q", out.String())
	}
}
