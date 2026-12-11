// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package secfile

import "github.com/whisper-sec/whisper-cli/internal/privilege"

// Cleanuper is the part of testing.TB ActAsRootForTest needs, so this file does not import testing
// into the production binary.
type Cleanuper interface{ Cleanup(func()) }

// ActAsRootForTest makes the process act as root, for every package (privilege.SetForTest), for the
// rest of the calling test (here: the no-follow walk), so another package's test, which is not
// root, can prove that its own call site goes through the walk. Directories the test
// creates are owned by the test's user, so the walk treats them as a user's directory and follows
// no link in them, which is the case under test. Never called from production code.
func ActAsRootForTest(t Cleanuper) { privilege.SetForTest(t, privilege.Root) }

// LeafSwapForTest runs beforeOpen between the walk's look at a leaf and the openat that reaches it,
// and afterOpen between that openat and the fstat that judges it, for the rest of the calling test:
// the two windows a user's link swap aims at. A nil hook leaves that window alone. Never called
// from production code.
func LeafSwapForTest(t Cleanuper, beforeOpen, afterOpen func()) {
	savedBefore, savedAfter := testHookBeforeLeafOpen, testHookAfterLeafOpen
	if beforeOpen != nil {
		testHookBeforeLeafOpen = beforeOpen
	}
	if afterOpen != nil {
		testHookAfterLeafOpen = afterOpen
	}
	t.Cleanup(func() { testHookBeforeLeafOpen, testHookAfterLeafOpen = savedBefore, savedAfter })
}
