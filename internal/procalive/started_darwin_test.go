// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package procalive

import "testing"

// exitedHolderIsGone: the reap ends the process's entry in the kernel's table, so the token is gone
// with it. Started may only read a token again if the pid was handed to another process.
func exitedHolderIsGone(t *testing.T, pid int, tok string) {
	t.Helper()
	if again, ok := Started(pid); ok && again == tok {
		t.Fatalf("an exited, reaped child still reads its start token %q", again)
	}
}

// Another account's process has a token too, launchd's here.
func TestStartedReadsAProcessOfAnotherAccount(t *testing.T) {
	if tok, ok := Started(1); !ok || tok == "" || tok == Self() {
		t.Fatalf("Started(1) = %q, %v", tok, ok)
	}
}
