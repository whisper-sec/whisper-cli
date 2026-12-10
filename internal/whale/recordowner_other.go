// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !unix && !windows

package whale

import "os"

// recordOwner is unknown here; an elevated stop then refuses to signal (holderCheck).
func recordOwner(os.FileInfo) string { return "" }

// recordIsCallers is false where a record's owner cannot be read.
func recordIsCallers(os.FileInfo) bool { return false }
