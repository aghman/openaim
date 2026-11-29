// Package prompt reads secrets (passphrases, the recovery phrase) from the
// terminal without echo, and gives up at once on Ctrl-C.
//
// golang.org/x/term's ReadPassword leaves the terminal's signal keys on, so
// Ctrl-C raises SIGINT; but the commands catch SIGINT (to shut down
// cleanly), and ReadPassword keeps waiting for Enter. Secret waits for the
// line and for SIGINT or SIGTERM together: on a signal it restores the
// terminal (echo back on) and returns ErrInterrupted without waiting for
// the read.
package prompt

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"
)

// ErrInterrupted means the user pressed Ctrl-C (or the process got SIGTERM)
// at the prompt. Commands exit with ExitInterrupted or their own cancel
// convention.
var ErrInterrupted = errors.New("interrupted")

// ExitInterrupted is the shell's exit status for a command stopped by
// SIGINT (128 + 2).
const ExitInterrupted = 130

// Secret writes prompt to out, then reads one line from the terminal fd
// with echo off and returns it without the line ending. A signal while it
// waits returns ErrInterrupted at once, with the terminal restored.
//
// After an interrupt the read is abandoned, not stopped: a goroutine stays
// blocked on fd until a line or EOF comes, and would take that input. The
// caller is expected to exit.
func Secret(fd int, out io.Writer, prompt string) ([]byte, error) {
	state, err := term.GetState(fd)
	if err != nil {
		return nil, fmt.Errorf("reading from the terminal: %w", err)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	fmt.Fprint(out, prompt)
	b, err := wait(
		func() ([]byte, error) { return term.ReadPassword(fd) },
		func() { _ = term.Restore(fd, state) },
		sig)
	fmt.Fprintln(out) // the user's Enter wasn't echoed either
	return b, err
}

// wait runs read and returns its result, unless a signal comes first: then
// it calls restore and returns ErrInterrupted without waiting for read.
func wait(read func() ([]byte, error), restore func(), sig <-chan os.Signal) ([]byte, error) {
	type result struct {
		b   []byte
		err error
	}
	got := make(chan result, 1) // buffered: an abandoned read can still finish
	go func() {
		b, err := read()
		got <- result{b, err}
	}()
	select {
	case r := <-got:
		return r.b, r.err
	case <-sig:
		restore()
		return nil, ErrInterrupted
	}
}
