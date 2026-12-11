// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !unix && !windows

package privilege

// currentReach: a platform with neither unix ownership nor Windows tokens has no reach to judge.
func currentReach() Reach { return None }
