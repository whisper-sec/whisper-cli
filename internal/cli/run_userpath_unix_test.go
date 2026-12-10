// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build unix

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/sysexec"
)

// Privileged, main replaces the process PATH with the trusted one, and `whisper run` still
// finds the user's own command on the PATH they started with and hands that PATH to it. The
// child is not looked up on the process PATH, where a command in the user's own bin would be
// "not found" after the reset.
func TestRunChildKeepsTheUsersPathAfterThePrivilegedReset(t *testing.T) {
	userBin := t.TempDir()
	out := filepath.Join(t.TempDir(), "child-path")
	tool := filepath.Join(userBin, "whisper-run-path-probe")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\nprintf '%s' \"$PATH\" > '"+out+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tool, 0o755); err != nil {
		t.Fatal(err)
	}
	userPath := userBin + string(os.PathListSeparator) + os.Getenv("PATH")
	t.Setenv("PATH", userPath)

	srv := recordingServer(t, []agentChoice{{name: "solo", addr: "2a04:2a01:9::abcd"}}, nil)
	defer srv.Close()
	defer stubEgressTail(t)()
	savedG := g
	g = globalFlags{controlURL: srv.URL, key: "whisper_live_test", quiet: true, timeout: 5 * time.Second}
	defer func() { g = savedG }()

	sysexec.ActHardenedForTest(t)
	if got := os.Getenv("PATH"); got != sysexec.TrustedPath() {
		t.Fatalf("the hardened process PATH = %q, want the trusted %q", got, sysexec.TrustedPath())
	}

	if err := runWithEgress("2a04:2a01:9::abcd", "", "", "whisper-run-path-probe", nil, false); err != nil {
		t.Fatalf("whisper run did not run the user's own command: %v", err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("the child never ran: %v", err)
	}
	if got := string(b); got != userPath || strings.Contains(got, "\n") {
		t.Fatalf("the child's PATH = %q, want the user's %q", got, userPath)
	}
}
