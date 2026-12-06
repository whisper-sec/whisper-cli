// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !unix

package testenv

import "os"

// ownedByRoot is false here: no process on this platform runs as uid 0, so RootRunState never asks.
func ownedByRoot(os.FileInfo) bool { return false }
