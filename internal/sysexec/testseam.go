// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package sysexec

import (
	"os"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// Cleanuper is the part of testing.TB ActPrivilegedForTest needs, so this file does not import
// testing into the production binary.
type Cleanuper interface{ Cleanup(func()) }

// ActPrivilegedForTest makes the process act as root, for every package (privilege.SetForTest), for
// the rest of the calling test (here: tools come from the trusted lookup), so another package's
// test, which is not root, can prove its own call site goes through that lookup. Never called from production code.
func ActPrivilegedForTest(t Cleanuper) { privilege.SetForTest(t, privilege.Root) }

// ActUnprivilegedForTest makes the process act as an ordinary user, for every package, for the rest
// of the calling test, so this package resolves tools from the inherited PATH. A test that stands a
// stub tool on PATH to drive its caller's parsing calls it, so the same test still drives that
// parsing when the suite runs as root. Never called from production code.
func ActUnprivilegedForTest(t Cleanuper) { privilege.SetForTest(t, privilege.None) }

// ActHardenedForTest runs HardenProcessPath as a privileged process would, for the rest of the
// calling test: PATH becomes TrustedPath and InheritedPath answers with the PATH the test had. The
// process PATH, the recording and the privilege seam are restored at cleanup, so another package's
// test can prove its call site still hands the user's PATH to the user's command. Never called from
// production code.
func ActHardenedForTest(t Cleanuper) {
	savedPath, savedSet := os.LookupEnv("PATH")
	inherited.Lock()
	savedRec := struct {
		captured, set bool
		value         string
	}{inherited.captured, inherited.set, inherited.value}
	inherited.captured = false
	inherited.Unlock()
	privilege.SetForTest(t, privilege.Root)
	t.Cleanup(func() {
		inherited.Lock()
		inherited.captured, inherited.set, inherited.value = savedRec.captured, savedRec.set, savedRec.value
		inherited.Unlock()
		if savedSet {
			_ = os.Setenv("PATH", savedPath)
		} else {
			_ = os.Unsetenv("PATH")
		}
	})
	HardenProcessPath()
}
