// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !(linux || darwin || freebsd || netbsd || openbsd || windows)

package secfile

// Cleanuper is the part of testing.TB ActAsRootForTest needs.
type Cleanuper interface{ Cleanup(func()) }

// ActAsRootForTest does nothing where the root walk does not exist; a test that needs it is
// built for the walk's platforms only.
func ActAsRootForTest(Cleanuper) {}
