// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin

package fleetdns

import (
	"os"
	"path/filepath"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// stateDir is under /var/db, which only root can change and which outlives a restart, as the
// resolver files do.
func stateDir() string { return "/var/db/whisper" }

// TakeClaim takes the right to serve this host's fleet names, without waiting.
func TakeClaim() (*Claim, error) {
	if privilege.Current() != privilege.Root {
		return nil, ErrNeedsAdmin
	}
	if err := os.MkdirAll(stateDir(), 0o755); err != nil {
		return nil, err
	}
	return lockFile(filepath.Join(stateDir(), claimFile))
}

// Forget removes what this package keeps on the host besides its routes. The caller holds the claim.
func Forget() {
	ForgetStanding()
	_ = os.Remove(filepath.Join(stateDir(), claimFile))
	_ = os.Remove(stateDir()) // only when nothing else is in it
}
