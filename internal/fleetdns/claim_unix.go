// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin || linux

package fleetdns

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// lockFile takes an exclusive flock on path, created 0600 so no other account can open it, let
// alone lock it. The directory must be one that only root can change.
//
// An uninstall removes the file while it holds the lock, so a lock is only good when the name still
// leads to the file that was locked; otherwise the file is opened again.
func lockFile(path string) (*Claim, error) {
	for {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
		if err != nil {
			return nil, err
		}
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			_ = f.Close()
			if errors.Is(err, unix.EWOULDBLOCK) {
				return nil, ErrServed
			}
			return nil, err
		}
		held, herr := f.Stat()
		named, nerr := os.Lstat(path)
		if herr == nil && nerr == nil && os.SameFile(held, named) {
			return &Claim{release: func() { _ = f.Close() }}, nil
		}
		_ = f.Close()
		if herr != nil {
			return nil, herr
		}
		if nerr != nil && !os.IsNotExist(nerr) {
			return nil, nerr
		}
	}
}
