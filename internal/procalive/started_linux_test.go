// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package procalive

import "testing"

// exitedHolderIsGone: on Linux the reap removes /proc/<pid>, so the token itself is gone and the
// start-time fence alone turns the record away. Started may only read a token again if the pid
// was handed to another process, and that one started at another time.
func exitedHolderIsGone(t *testing.T, pid int, tok string) {
	t.Helper()
	if again, ok := Started(pid); ok && again == tok {
		t.Fatalf("an exited, reaped child still reads its start token %q", again)
	}
}
