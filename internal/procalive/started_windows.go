// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package procalive

import (
	"math"
	"strconv"

	"golang.org/x/sys/windows"
)

// Started reads pid's creation time as a token (see started.go).
func Started(pid int) (string, bool) {
	ft, ok := creation(pid)
	if !ok {
		return "", false
	}
	return strconv.FormatInt(ft.Nanoseconds(), 10), true
}

// AliveCreatedAt says whether pid is alive and was created at created, a FILETIME packed as
// high<<32|low (the form internal/enforce stamps on its filters). As with SameStart, a creation
// time that cannot be read leaves the answer to Alive.
func AliveCreatedAt(pid uint32, created uint64) bool {
	if !Alive(int(pid)) {
		return false
	}
	ft, ok := creation(int(pid))
	return !ok || uint64(ft.HighDateTime)<<32|uint64(ft.LowDateTime) == created
}

func creation(pid int) (windows.Filetime, bool) {
	if pid <= 0 || pid > math.MaxUint32 {
		return windows.Filetime{}, false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return windows.Filetime{}, false
	}
	defer windows.CloseHandle(h) //nolint:errcheck
	var c, e, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return windows.Filetime{}, false
	}
	return c, true
}
