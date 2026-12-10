// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package whale

import (
	"os"

	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// recordOwner on Windows is the account running this process. The record lives in that
// account's own profile, and a holder it started, elevated or not, runs as the same account; a
// LocalSystem service or another user's process never does.
func recordOwner(os.FileInfo) string {
	if sid := secfile.CurrentUserSID(); sid != nil {
		return sid.String()
	}
	return ""
}

// recordIsCallers is always false on Windows: the record sits in the user's own profile, which a
// process of that user without elevation can write, so its owner proves nothing about who wrote it.
func recordIsCallers(os.FileInfo) bool { return false }
