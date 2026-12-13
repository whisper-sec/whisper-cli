// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package cli

import (
	"testing"

	"golang.org/x/sys/windows"
)

// pinPID keeps pid from being reused until the test ends. Windows does not hand out a pid while
// any handle to its process object is open, so one is opened here, before the process is
// waited on, and closed in Cleanup.
func pinPID(t *testing.T, pid int) {
	t.Helper()
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		t.Fatalf("could not pin pid %d: %v", pid, err)
	}
	t.Cleanup(func() { _ = windows.CloseHandle(h) })
}
