// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// Only Windows can hold the elevated and LocalSystem reaches, and the privilege seam refuses them
// anywhere else, so this proof lives where the platform can give it.

// TestPanelShowElevatedOnWindowsStillNamesThePlatform: an elevated or LocalSystem process is
// beyond the user's reach, so on Windows `panel show` now reads as privileged. That
// reading must not change its answer: there is no panel on that platform, so it says so (501),
// never the console-owner refusal (409), and it opens nothing. Through the production predicate.
func TestPanelShowElevatedOnWindowsStillNamesThePlatform(t *testing.T) {
	for _, r := range []privilege.Reach{privilege.WindowsElevated, privilege.LocalSystem} {
		t.Run(r.String(), func(t *testing.T) {
			privilege.SetForTest(t, r)
			savedUID := panelConsoleUID
			panelConsoleUID = func() (int, error) { return 0, errors.New("there is no macOS console on this platform") }
			t.Cleanup(func() { panelConsoleUID = savedUID })
			console := readPanelConsole()
			if !console.privileged {
				t.Fatalf("%s did not read as privileged", r)
			}
			ran := 0
			_, err := panelShowAs(console, false, "", t.TempDir(), panelBundleInstalled,
				func([]string) error { ran++; return nil })
			var pe *client.ProblemError
			if !errors.As(err, &pe) || pe.Status != 501 || !strings.Contains(pe.Detail, "macOS") {
				t.Fatalf("got %v, want the 501 naming the platform", err)
			}
			if ran != 0 {
				t.Fatal("something was launched")
			}
		})
	}
}
