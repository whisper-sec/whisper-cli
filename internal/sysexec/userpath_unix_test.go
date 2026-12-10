// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build unix

package sysexec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// resetRecording forgets what HardenProcessPath recorded and restores PATH, for the rest of the
// test, so each test starts as a fresh process would.
func resetRecording(t *testing.T) {
	t.Helper()
	saved := os.Getenv("PATH")
	inherited.Lock()
	inherited.captured = false
	inherited.Unlock()
	t.Cleanup(func() {
		inherited.Lock()
		inherited.captured = false
		inherited.Unlock()
		_ = os.Setenv("PATH", saved)
	})
}

// Privileged, the process PATH is the trusted one before any command runs, so a dependency's
// bare exec.Command("launchctl") does not reach the user's directories; the PATH the
// process started with is kept for `whisper run` alone.
func TestHardenProcessPathPrivilegedInstallsTheTrustedPath(t *testing.T) {
	resetRecording(t)
	actPrivileged(t)
	user := "/opt/homebrew/bin:/Users/someone/bin:/usr/bin"
	t.Setenv("PATH", user)
	HardenProcessPath()
	if got := os.Getenv("PATH"); got != TrustedPath() {
		t.Fatalf("privileged PATH = %q, want %q", got, TrustedPath())
	}
	if v, set := InheritedPath(); !set || v != user {
		t.Fatalf("InheritedPath = %q %v, want %q", v, set, user)
	}
	var paths []string
	for _, kv := range UserEnviron() {
		if strings.HasPrefix(kv, "PATH=") {
			paths = append(paths, kv)
		}
	}
	if len(paths) != 1 || paths[0] != "PATH="+user {
		t.Fatalf("UserEnviron PATH entries = %q, want exactly PATH=%s", paths, user)
	}
}

func TestHardenProcessPathUnprivilegedLeavesPathAlone(t *testing.T) {
	resetRecording(t)
	saved := privileged
	privileged = func() bool { return false }
	t.Cleanup(func() { privileged = saved })
	user := "/home/someone/bin:/usr/bin"
	t.Setenv("PATH", user)
	HardenProcessPath()
	if got := os.Getenv("PATH"); got != user {
		t.Fatalf("unprivileged PATH = %q, want it untouched (%q)", got, user)
	}
}

// LookUserPath finds the user's command on the PATH they started with, not on the trusted one,
// and keeps exec.LookPath's refusal of a result relative to the working directory.
func TestLookUserPathSearchesTheInheritedPath(t *testing.T) {
	resetRecording(t)
	actPrivileged(t)
	dir := t.TempDir()
	tool := writeTool(t, dir, "whisper-user-tool", "true")
	t.Setenv("PATH", dir+":/usr/bin")
	HardenProcessPath()
	got, err := LookUserPath("whisper-user-tool")
	if err != nil || got != tool {
		t.Fatalf("LookUserPath = %q %v, want %q", got, err, tool)
	}
	if _, err := LookUserPath("no-such-whisper-user-tool"); err == nil {
		t.Fatal("a missing command must be an error")
	}
	if p, err := LookUserPath(filepath.Join(dir, "whisper-user-tool")); err != nil || p != tool {
		t.Fatalf("an absolute name: %q %v", p, err)
	}
}
