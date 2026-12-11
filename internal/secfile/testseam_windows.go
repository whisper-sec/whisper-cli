// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package secfile

import "github.com/whisper-sec/whisper-cli/internal/privilege"

// Cleanuper is the part of testing.TB the test seams need, so this file does not import testing
// into the production binary.
type Cleanuper interface{ Cleanup(func()) }

// ActAsRootForTest has nothing to switch on Windows, where no process acts as unix root.
func ActAsRootForTest(Cleanuper) {}

// ActElevatedForTest makes this package act as it does for an elevated or LocalSystem process
// for the rest of the calling test, so another package's test can prove that its own call site
// takes the elevated read and write paths. Directories the test creates belong to the test's
// account, which the guard trusts, so a test arranges the untrusted case itself (a junction, a
// file another principal owns, a directory others can change). Never called from production code.
func ActElevatedForTest(t Cleanuper) { setElevatedForTest(t, true) }

// ActUnelevatedForTest is the other side, for a test's control case: a hosted Windows runner
// runs the suite elevated, so "not elevated" has to be said rather than assumed.
func ActUnelevatedForTest(t Cleanuper) { setElevatedForTest(t, false) }

func setElevatedForTest(t Cleanuper, on bool) {
	if on {
		privilege.SetForTest(t, privilege.WindowsElevated)
		return
	}
	privilege.SetForTest(t, privilege.None)
}

// StandInProgramDataForTest makes dir stand in for %ProgramData% for the rest of the calling
// test, so another package's test can drive the machine-directory guard (the squatted and loose
// %ProgramData%\Whisper cases) without touching the host's real one. Never called from
// production code.
func StandInProgramDataForTest(t Cleanuper, dir string) {
	saved := programDataFn
	programDataFn = func() string { return dir }
	t.Cleanup(func() { programDataFn = saved })
}
