package airtime

import "time"

// Clock is the Governor's time source; the same shape as router.Clock.
// Tests inject a fake one; nil means the real clock.
type Clock interface {
	Now() time.Time
	// AfterFunc calls f in its own goroutine once d has passed.
	AfterFunc(d time.Duration, f func()) Timer
}

// Timer is a pending AfterFunc call. It is an alias of the unnamed
// interface so that any clock whose AfterFunc returns one fits.
type Timer = interface {
	// Stop prevents the call if it hasn't started.
	Stop() bool
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) AfterFunc(d time.Duration, f func()) Timer { return time.AfterFunc(d, f) }
