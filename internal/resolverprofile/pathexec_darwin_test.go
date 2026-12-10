// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package resolverprofile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/sysexec"
)

// `sudo whisper resolver apply` with the user's PATH kept: a cp, curl or networksetup the user
// put first on PATH is never what the plan runs, and a Shell step's own commands resolve from the
// system directories too.
func TestPrivilegedPlanStepsNeverRunAToolFromTheInheritedPath(t *testing.T) {
	sysexec.ActPrivilegedForTest(t)
	planted := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	for _, name := range []string{"cp", "curl", "networksetup", "systemctl", "true", "bash", "sh"} {
		if err := os.WriteFile(filepath.Join(planted, name), []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", planted+string(os.PathListSeparator)+os.Getenv("PATH"))

	if err := realDarwinRunCmd([]string{"true"}); err != nil {
		t.Fatalf("the system true must run: %v", err)
	}
	if err := realDarwinRunCmd([]string{"/bin/sh", "-c", "true"}); err != nil {
		t.Fatalf("the system shell must run: %v", err)
	}
	if err := realDarwinRunCmd([]string{"sh", "-c", "cp /dev/null /dev/null; true"}); err != nil {
		t.Fatalf("a shell step resolving its own commands: %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a planted tool ran under a privileged plan")
	}
}
