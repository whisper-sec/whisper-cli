//go:build !(linux || darwin || freebsd || netbsd || openbsd || windows)

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package projcfg

// RootMayTrustDir is the unix ownership test for the upward config search; it only matters for
// a process acting as root, which this platform never is (see privilege.TrustedPathsForFiles).
func RootMayTrustDir(string) bool { return true }
