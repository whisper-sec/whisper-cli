// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package sysexec

import "os"

// Cleanuper is the part of testing.TB ActPrivilegedForTest needs, so this file does not import
// testing into the production binary.
type Cleanuper interface{ Cleanup(func()) }

// ActPrivilegedForTest makes this package resolve tools as it does for a privileged process for
// the rest of the calling test, so another package's test, which is not root, can prove its own
// call site goes through the trusted lookup. Never called from production code.
func ActPrivilegedForTest(t Cleanuper) {
	saved := privileged
	privileged = func() bool { return true }
	t.Cleanup(func() { privileged = saved })
}

// ActUnprivilegedForTest makes this package resolve tools from the inherited PATH, as it does for
// an ordinary user, for the rest of the calling test. A test that stands a stub tool on PATH to
// drive its caller's parsing calls it, so the same test still drives that parsing when the suite
// runs as root. Never called from production code.
func ActUnprivilegedForTest(t Cleanuper) {
	saved := privileged
	privileged = func() bool { return false }
	t.Cleanup(func() { privileged = saved })
}

// ActHardenedForTest runs HardenProcessPath as a privileged process would, for the rest of the
// calling test: PATH becomes TrustedPath and InheritedPath answers with the PATH the test had.
// The process PATH, the recording and the privilege seam are restored at cleanup, so another
// package's test can prove its call site still hands the user's PATH to the user's command.
// Never called from production code.
func ActHardenedForTest(t Cleanuper) {
	savedPath, savedSet := os.LookupEnv("PATH")
	inherited.Lock()
	savedRec := struct {
		captured, set bool
		value         string
	}{inherited.captured, inherited.set, inherited.value}
	inherited.captured = false
	inherited.Unlock()
	savedPriv := privileged
	privileged = func() bool { return true }
	t.Cleanup(func() {
		privileged = savedPriv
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
