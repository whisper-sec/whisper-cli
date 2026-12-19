// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin

package enforce

import (
	"os"
	"os/exec"
	"testing"
)

// The test process is a live holder under its own start time, and not under any other.
func TestHolderAliveReadsTheCurrentProcess(t *testing.T) {
	pid := os.Getpid()
	start, ok := processStart(pid)
	if !ok {
		t.Fatal("cannot read this process's start time")
	}
	if !holderAlive(pid, start) {
		t.Fatal("this process reads as dead under its own start time")
	}
	if holderAlive(pid, start+1) {
		t.Fatal("a different start time is another process, yet it reads as alive")
	}
}

// A pid whose process has exited and been reaped is dead (ESRCH), whatever start time is asked.
func TestHolderAliveSeesAReapedChildAsDead(t *testing.T) {
	cmd := exec.Command("/usr/bin/true")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start a child: %v", err)
	}
	pid := cmd.Process.Pid
	start, _ := processStart(pid)
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if holderAlive(pid, start) {
		t.Fatal("a reaped child reads as alive")
	}
	if holderAlive(0, 0) || holderAlive(-1, 0) {
		t.Fatal("a non-positive pid reads as alive")
	}
}
