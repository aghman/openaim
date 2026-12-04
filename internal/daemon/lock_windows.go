//go:build windows

package daemon

import (
	"os"

	"golang.org/x/sys/windows"
)

var errWouldBlock = windows.ERROR_LOCK_VIOLATION

// Windows byte-range locks are mandatory: while one handle holds a range,
// reads and writes of it through any other handle fail. Locking the pid
// text itself would keep everyone else (LockHeld, a second daemon naming the
// holder, a person running type openaimd.pid) from reading it. So the lock
// covers one byte far past any content the file will ever have, which no
// read of the pid touches; the file's contents stay readable by all. Locking
// beyond the end of a file is allowed and doesn't extend it.
//
// LockFileEx locks belong to the handle, so a second open of the same file
// conflicts even within one process, as flock does on Unix.
const (
	lockOffsetHigh = 0x40000000 // offset 1<<62
	lockOffsetLow  = 0
)

func lockRange() *windows.Overlapped {
	return &windows.Overlapped{Offset: lockOffsetLow, OffsetHigh: lockOffsetHigh}
}

func lockFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, lockRange())
}

func unlockFile(f *os.File) error {
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, lockRange())
}
