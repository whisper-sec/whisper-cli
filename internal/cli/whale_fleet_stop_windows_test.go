// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"os/exec"
	"slices"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

var longChild = []string{"ping", "-n", "5", "127.0.0.1"}

// Ctrl-Break stands in for Ctrl-C: Windows delivers it to one process group, and Go reads both as an
// interrupt.
func TestCtrlCNeverLeavesTheRoute(t *testing.T) {
	for way := range fleetStopWays {
		t.Run(way, func(t *testing.T) {
			state, down := stopOne(t, way, func(c *exec.Cmd) {
				c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
			}, func(c *exec.Cmd) {
				if err := windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(c.Process.Pid)); err != nil {
					t.Error(err)
				}
			})
			if !down {
				t.Error("the process is gone and its route is still there")
			}
			want := uint32(controlCExit)
			if slices.Contains(waysThatWait, way) {
				want = ownExit
			}
			if got := uint32(state.ExitCode()); got != want {
				t.Errorf("exit status %#x, want %#x", got, want)
			}
		})
	}
}
