// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !linux

package privilege

// effectiveCaps: only Linux has per-process capabilities that pass through exec; elsewhere the
// effective user id alone says whether a process is privileged.
func effectiveCaps() (uint64, bool) { return 0, false }

// capsPossible: only Linux has per-process capabilities.
const capsPossible = false
