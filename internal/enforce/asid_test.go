// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

import "testing"

func TestWithASIDReplacesAForgedMark(t *testing.T) {
	got := withASID([]string{"A=1", ASIDEnv + "=999", "WHISPER_ENFORCED_ASIDX=keep", "B=2"}, 192107)
	want := []string{"A=1", "WHISPER_ENFORCED_ASIDX=keep", "B=2", ASIDEnv + "=192107"}
	if len(got) != len(want) {
		t.Fatalf("got %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	if s := itoa32(-12); s != "-12" {
		t.Fatalf("itoa32(-12) = %q", s)
	}
}
