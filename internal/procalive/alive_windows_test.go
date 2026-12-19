// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package procalive

import (
	"math"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestAliveForThisProcess: the process asking is running.
func TestAliveForThisProcess(t *testing.T) {
	if !Alive(os.Getpid()) {
		t.Fatal("the current process reads as dead")
	}
}

// TestAliveRefusesPidsThatCannotExist: zero, negative and out-of-range pids are never alive.
func TestAliveRefusesPidsThatCannotExist(t *testing.T) {
	pids := []int{0, -1, math.MinInt32}
	if strconv.IntSize == 64 {
		beyond := int64(math.MaxUint32) + 1 // beyond a DWORD, so never truncated onto a real pid
		pids = append(pids, int(beyond))
	}
	for _, pid := range pids {
		if Alive(pid) {
			t.Fatalf("pid %d reads as alive", pid)
		}
	}
}

// holdHandle opens pid the way a third party would (an antivirus scanner, a job-object monitor)
// and keeps the handle open until the test ends. os/exec cannot stand in for it: a successful
// Wait releases the parent's own handle.
func holdHandle(t *testing.T, pid int) {
	t.Helper()
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		t.Fatalf("could not hold a handle to pid %d: %v", pid, err)
	}
	t.Cleanup(func() { _ = windows.CloseHandle(h) })
}

// openSucceeds is the control: with a handle held, OpenProcess on an exited pid still succeeds,
// which is the state the old FindProcess check read as alive.
func openSucceeds(t *testing.T, pid int) {
	t.Helper()
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		t.Fatalf("control: OpenProcess on exited pid %d failed (%v), so the held handle is not doing its job", pid, err)
	}
	_ = windows.CloseHandle(h)
}

// TestAliveIsFalseForAnExitedChildWhoseHandleIsStillHeld is the defect itself: another
// handle keeps the exited child's process object, and its pid, alive. OpenProcess still
// succeeds, which the old FindProcess check called alive; the object is signalled, so Alive
// must not.
func TestAliveIsFalseForAnExitedChildWhoseHandleIsStillHeld(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	if err := cmd.Start(); err != nil {
		t.Fatalf("could not start a short-lived process: %v", err)
	}
	pid := cmd.Process.Pid
	holdHandle(t, pid)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the short-lived process failed: %v", err)
	}
	openSucceeds(t, pid)
	if Alive(pid) {
		t.Fatalf("pid %d exited but reads as alive while a handle to it is held", pid)
	}
}

// TestAliveFollowsARunningChildToItsExit: alive while it runs, dead once killed and reaped,
// with a third-party handle open throughout.
func TestAliveFollowsARunningChildToItsExit(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSleep$")
	cmd.Env = append(os.Environ(), "PROCALIVE_HELPER_SLEEP=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("could not start a child: %v", err)
	}
	pid := cmd.Process.Pid
	holdHandle(t, pid)
	if !Alive(pid) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("running child %d reads as dead", pid)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill: %v", err)
	}
	_ = cmd.Wait()
	openSucceeds(t, pid)
	if Alive(pid) {
		t.Fatalf("killed child %d reads as alive while a handle to it is held", pid)
	}
}

// TestHelperSleep is the child of TestAliveFollowsARunningChildToItsExit: it blocks until it
// is killed. Run without the variable, it does nothing.
func TestHelperSleep(t *testing.T) {
	if os.Getenv("PROCALIVE_HELPER_SLEEP") != "1" {
		t.Skip("helper process only")
	}
	time.Sleep(time.Hour)
}

// AliveCreatedAt is enforce's run fence: this process at its own creation time is alive,
// the same pid at another creation time is a reused pid, and a pid that cannot exist is gone.
func TestAliveCreatedAtFencesOnTheCreationTime(t *testing.T) {
	ft, ok := creation(os.Getpid())
	if !ok {
		t.Fatal("cannot read this process's creation time")
	}
	created := uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)
	me := uint32(os.Getpid())
	if !AliveCreatedAt(me, created) {
		t.Fatal("this process at its own creation time reads as gone")
	}
	if AliveCreatedAt(me, created+1) {
		t.Fatal("a live pid at another creation time reads as the recorded run")
	}
	if AliveCreatedAt(0xFFFFFFF0, created) {
		t.Fatal("a pid that cannot exist reads as alive")
	}
}
