// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"strings"
	"testing"
)

// A process holding only capabilities is not root, so login's no-browser note does not call it
// root.
func TestPrivilegedNoBrowserNoteDoesNotSayRoot(t *testing.T) {
	if strings.Contains(privilegedNoBrowserNote, "root") || !strings.Contains(privilegedNoBrowserNote, "elevated rights") {
		t.Fatalf("note = %q", privilegedNoBrowserNote)
	}
}

// Windows has no root: the config search's refusal names who it does trust there.
func TestTrustedWritersIsPlatformCorrect(t *testing.T) {
	if got := trustedWriters("windows"); strings.Contains(got, "root") || !strings.Contains(got, "Administrators") {
		t.Fatalf("windows: %q", got)
	}
	for _, goos := range []string{"linux", "darwin", "freebsd"} {
		if got := trustedWriters(goos); got != "you or root" {
			t.Fatalf("%s: %q", goos, got)
		}
	}
}
