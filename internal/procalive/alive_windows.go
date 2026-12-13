// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package procalive

import (
	"errors"
	"math"

	"golang.org/x/sys/windows"
)

// stillActive is STILL_ACTIVE, the exit code GetExitCodeProcess reports for a running process.
const stillActive = 259

// Alive reports whether pid names a running process.
//
// A pid that does not exist (OpenProcess says ERROR_INVALID_PARAMETER) is dead, and so is one
// whose process object is signalled, which is what an exited process is even while a handle
// to it keeps the object, and so the pid, from going away. A process this caller may not open
// at all exists but is not ours to read, and is counted alive: every caller uses the answer to
// decide whether a record may be discarded, and keeping a stale record is the safe mistake.
func Alive(pid int) bool {
	if pid <= 0 || pid > math.MaxUint32 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err == nil {
		defer windows.CloseHandle(h) //nolint:errcheck
		ev, werr := windows.WaitForSingleObject(h, 0)
		if werr != nil {
			return true // the wait itself failed: we cannot say it exited, so it has not
		}
		return ev == uint32(windows.WAIT_TIMEOUT)
	}
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return aliveByExitCode(uint32(pid))
	}
	return !errors.Is(err, windows.ERROR_INVALID_PARAMETER)
}

// aliveByExitCode is the second try for a process whose DACL grants query but not SYNCHRONIZE
// (a service, or another login's process): its exit code is STILL_ACTIVE until it exits. When
// even that is refused the process exists and is counted alive. A process that exited WITH
// code 259 also reads alive here; that is the accepted error, on the side of keeping a record.
func aliveByExitCode(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return !errors.Is(err, windows.ERROR_INVALID_PARAMETER)
	}
	defer windows.CloseHandle(h) //nolint:errcheck
	var code uint32
	if windows.GetExitCodeProcess(h, &code) != nil {
		return true
	}
	return code == stillActive
}
