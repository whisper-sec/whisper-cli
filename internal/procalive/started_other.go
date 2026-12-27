// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !windows && !linux && !darwin

package procalive

// Started has no start token to read on this platform, so records carry none and SameStart
// leaves every verdict to the liveness check.
func Started(int) (string, bool) { return "", false }
