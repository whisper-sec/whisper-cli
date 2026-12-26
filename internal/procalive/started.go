// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package procalive

import (
	"os"
	"sync"
)

// A pid names a process only until it exits; the system may then hand the same number to an
// unrelated one. So a record that keeps a pid also keeps the holder's start time, and a holder
// is judged alive only while its pid is alive AND started at that same time.
//
// Started is that start time as an opaque token, compared only for equality: on Windows the
// creation FILETIME in nanoseconds, on Linux the starttime field of /proc/<pid>/stat, on macOS
// the kernel's start time in seconds and microseconds. They are the forms internal/whale's serve record has carried since its identity fence, so the same
// process reads the same token through both. Elsewhere there is no token and ok is false.
//
// A token says which process a pid names, never whether it still runs. An exited process can
// keep reading its token: a Linux zombie until it is reaped, and a Windows process for as long
// as any handle anywhere keeps its object, which Wait in the parent does not end. So the fence
// is always taken together with a liveness check (Alive on Windows), and that pair, not the
// token alone, is what turns away the record of a holder that has exited.

// Self is this process's own start token, read once ("" where the platform has none).
var Self = sync.OnceValue(func() string {
	s, _ := Started(os.Getpid())
	return s
})

// SameStart says whether pid may still be the process that recorded the start token recorded.
// It is false only when both tokens are known and differ: a record written before tokens
// existed, or a process whose start time cannot be read (another account's, say), keeps the
// verdict the liveness check alone gave, so a fence never deletes a live holder's record.
func SameStart(pid int, recorded string) bool {
	if recorded == "" {
		return true
	}
	now, ok := Started(pid)
	return !ok || now == recorded
}
