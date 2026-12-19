// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !darwin

package enforce

// SweepICMPBlocks has nothing to sweep here: only the macOS enforced run loads pf anchors.
func SweepICMPBlocks(bool) int { return 0 }
