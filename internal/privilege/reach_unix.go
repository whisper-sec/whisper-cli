// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build unix

package privilege

import "os"

// currentReach is the unix reach: the effective uid, then the effective capability set (Linux).
func currentReach() Reach {
	caps, _ := effectiveCaps()
	return classifyUnix(os.Geteuid(), caps)
}

// unixReach: effective uid 0 is a reach a process here can hold; a Windows token is not.
const unixReach, windowsReach = true, false
