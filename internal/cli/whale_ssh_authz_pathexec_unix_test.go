// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/sysexec"
)

// `sudo whisper whale ssh-authz install` validates the sshd configuration with the system sshd,
// never one the invoking user put first on a PATH sudo kept.
func TestSSHAuthzInstallNeverRunsAPlantedSshd(t *testing.T) {
	sysexec.ActPrivilegedForTest(t)
	planted := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	if err := os.WriteFile(filepath.Join(planted, "sshd"), []byte("#!/bin/sh\ntouch "+marker+"\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", planted+string(os.PathListSeparator)+os.Getenv("PATH"))
	cfg := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(cfg, []byte("Port 22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Whether the system has an sshd or not, the answer must not come from the planted one.
	_, _ = sshAuthzSshdTest(cfg)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("ran the sshd planted on the inherited PATH")
	}
}
