// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux

package secfile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// A service that is not root but holds CAP_DAC_READ_SEARCH (the sensor unit's ambient set under an
// operator's User= drop-in) reads past file permissions, so it must take the no-follow walk too: a
// link a user left in a directory it reads is refused, not followed.
func TestACapableNonRootServiceNeverReadsThroughALink(t *testing.T) {
	savedTrust := trustedDir
	t.Cleanup(func() { trustedDir = savedTrust })
	trustMine(t)
	target, _ := canary(t)
	link := filepath.Join(userDir(t), "rules.yml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	privilege.SetForTest(t, privilege.FileCaps)
	if !privileged() || !privilege.FollowsNoLinks() {
		t.Fatal("a process holding a file-DAC capability must count as privileged")
	}
	if _, err := ReadFile(link); err == nil {
		t.Fatal("read through a link while holding CAP_DAC_READ_SEARCH")
	} else {
		assertRefusedSymlink(t, err)
	}

	if os.Geteuid() == 0 {
		return // the control below is the plain-user half, which root never takes
	}
	privilege.SetForTest(t, privilege.None)
	if privileged() {
		t.Fatal("a plain user without capabilities is not privileged")
	}
	if b, err := ReadFile(link); err != nil || string(b) != canaryText {
		t.Fatalf("a plain user reads through their own link as before: %q %v", b, err)
	}
}
