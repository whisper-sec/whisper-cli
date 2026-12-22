// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package procalive

import (
	"os"
	"os/exec"
	"strconv"
	"testing"

	"golang.org/x/sys/windows"
)

// exitedHolderIsGone: on Windows the token is NOT what goes away at the reap. Wait closes only
// the parent's handle; the process object, and with it the pid and its creation time, stays
// readable until the LAST handle anywhere is closed, and other processes (the console
// subsystem, an antivirus scanner, a job monitor) close theirs on their own schedule. So the
// token may still read, and it is the exited child's own: a pid cannot be reused while its
// object exists. What is gone, deterministically, is the holder: the object was signalled
// before Wait returned and stays signalled, so the checks every caller makes, Alive with
// SameStart and enforce's AliveCreatedAt, must turn the record away now, with no wait.
func exitedHolderIsGone(t *testing.T, pid int, tok string) {
	t.Helper()
	if Alive(pid) && SameStart(pid, tok) {
		t.Fatalf("pid %d exited and was reaped but still reads as the holder that recorded %q", pid, tok)
	}
	if AliveCreatedAt(uint32(pid), packedCreation(t, tok)) {
		t.Fatalf("pid %d exited and was reaped but still passes the creation-time fence", pid)
	}
}

// packedCreation turns a token back into the FILETIME high<<32|low that enforce stamps.
func packedCreation(t *testing.T, tok string) uint64 {
	t.Helper()
	ns, err := strconv.ParseInt(tok, 10, 64)
	if err != nil {
		t.Fatalf("token %q is not a nanosecond count: %v", tok, err)
	}
	ft := windows.NsecToFiletime(ns)
	return uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)
}

// The CI state behind the intermittent red, made to happen every run: a third-party handle is
// held across the child's exit, so its object outlives the reap. The token still reads, and is
// the child's own (the control: this is exactly what a lingering handle elsewhere did to the old
// assertion that the token itself is gone). The holder is gone all the same.
func TestStarted_AnExitedChildsTokenOutlivesItWhileAHandleIsHeld(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), "PROCALIVE_HOLD=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	holdHandle(t, pid)
	tok, ok := Started(pid)
	if !ok || tok == "" {
		_ = in.Close()
		_ = cmd.Wait()
		t.Fatalf("Started(child) = %q, %v", tok, ok)
	}
	if !Alive(pid) || !SameStart(pid, tok) {
		_ = in.Close()
		_ = cmd.Wait()
		t.Fatal("the running child does not read as the holder of its own token")
	}
	_ = in.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child: %v", err)
	}
	openSucceeds(t, pid)
	if again, ok := Started(pid); !ok || again != tok {
		t.Fatalf("control: with a handle held, Started(exited child) = %q, %v; want its own token %q", again, ok, tok)
	}
	exitedHolderIsGone(t, pid, tok)
}
