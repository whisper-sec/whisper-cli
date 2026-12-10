// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// plantOpener puts a fake xdg-open (open on macOS) first on PATH that leaves a marker when run.
func plantOpener(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return marker
}

func waitForMarker(path string) bool {
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(path); err == nil {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// As root, the login never launches the user's configured opener: it says why and runs nothing.
func TestOpenBrowserAsRootRunsNothing(t *testing.T) {
	saved := browserPrivileged
	browserPrivileged = func() bool { return true }
	t.Cleanup(func() { browserPrivileged = saved })
	marker := plantOpener(t)
	if err := openBrowser("https://example.invalid/device"); !errors.Is(err, errBrowserWhilePrivileged) {
		t.Fatalf("got %v, want the privileged refusal", err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("an opener ran as root")
	}
}

// For an ordinary user the opener on the user's own PATH is exactly what should run.
func TestOpenBrowserAsAUserRunsTheirOpener(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the plain-user case cannot be exercised as root")
	}
	saved := browserPrivileged
	browserPrivileged = func() bool { return false }
	t.Cleanup(func() { browserPrivileged = saved })
	marker := plantOpener(t)
	if err := openBrowser("https://example.invalid/device"); err != nil {
		t.Fatal(err)
	}
	if !waitForMarker(marker) {
		t.Fatal("the user's opener did not run")
	}
}

// Real root, no seam: the production predicate stands the browser down.
func TestOpenBrowserUnderRealRootStandsDown(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	marker := plantOpener(t)
	if err := openBrowser("https://example.invalid/device"); !errors.Is(err, errBrowserWhilePrivileged) {
		t.Fatalf("got %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("an opener ran as root")
	}
}
