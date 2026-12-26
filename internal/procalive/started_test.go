// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin || linux || windows

package procalive

import (
	"io"
	"os"
	"os/exec"
	"testing"
)

// A child that lives until its stdin closes, so a test holds a second real process for as long
// as it needs one and ends it without a signal.
func TestMain(m *testing.M) {
	if os.Getenv("PROCALIVE_HOLD") == "1" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestSelfIsThisProcesssStartToken(t *testing.T) {
	now, ok := Started(os.Getpid())
	if !ok || now == "" {
		t.Fatalf("Started(self) = %q, %v: this platform has a token", now, ok)
	}
	if Self() != now {
		t.Fatalf("Self() = %q, Started(self) = %q", Self(), now)
	}
}

func TestSameStart_TheRecordingProcessMatchesItsOwnToken(t *testing.T) {
	if !SameStart(os.Getpid(), Self()) {
		t.Fatal("this process does not match the token it records")
	}
}

// The reused-pid case: the pid is alive, but it started at another time than the record says.
func TestSameStart_AnotherStartTimeIsAnotherProcess(t *testing.T) {
	if SameStart(os.Getpid(), Self()+"0") {
		t.Fatal("a live pid with another start time reads as the recorded holder")
	}
}

func TestSameStart_ARecordWithoutATokenKeepsThePidVerdict(t *testing.T) {
	for _, pid := range []int{os.Getpid(), 0x7FFFFFF0, 0, -1} {
		if !SameStart(pid, "") {
			t.Fatalf("pid %d: a record written before tokens existed was fenced out", pid)
		}
	}
}

// A start time this process cannot read is not proof of another process, so the fence stands
// aside and the liveness check alone decides.
func TestSameStart_AnUnreadableStartLeavesThePidVerdict(t *testing.T) {
	if _, ok := Started(0x7FFFFFF0); ok {
		t.Fatal("a pid that cannot exist has a start time")
	}
	if !SameStart(0x7FFFFFF0, "42") {
		t.Fatal("an unreadable start time fenced a record out")
	}
}

// Round trip through a real second process: its token is its own, matches while it lives, and
// once it has exited and been reaped the pid no longer passes as that holder. What "gone" means
// is the platform's own (exitedHolderIsGone): Linux drops /proc/<pid> at the reap, while Windows
// keeps an exited process's object, start time and all, for as long as anyone holds a handle.
func TestStarted_AChildsTokenRoundTripsUntilItExits(t *testing.T) {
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
	tok, ok := Started(pid)
	if !ok || tok == "" {
		_ = in.Close()
		_ = cmd.Wait()
		t.Fatalf("Started(child) = %q, %v", tok, ok)
	}
	if !SameStart(pid, tok) {
		t.Error("the child does not match its own token")
	}
	if tok == Self() && pid != os.Getpid() {
		t.Logf("child and parent started in the same tick (%s); tokens are equal by time, not by pid", tok)
	}
	_ = in.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child: %v", err)
	}
	exitedHolderIsGone(t, pid, tok)
}
