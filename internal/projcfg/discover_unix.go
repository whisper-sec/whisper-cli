//go:build linux || darwin || freebsd || netbsd || openbsd

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package projcfg

import (
	"os"
	"strconv"
	"syscall"
)

// RootMayTrustDir reports whether a process acting as root may adopt a .whisper/config found in
// dir while it searches upward from the working directory.
//
// Whoever can create entries in dir can create dir/.whisper/config, so root only trusts a
// directory that just root, or the login that ran sudo, can write: owned by one of them and
// writable by neither group nor other. A shared directory such as /tmp fails (a sticky bit only
// stops others deleting an entry, not creating one), and so does a directory another login owns.
// The search stops at the first directory that fails, because everything above it was reached
// through a place someone else could have arranged. An explicit --config is never searched for,
// so this does not apply to it.
func RootMayTrustDir(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return false
	}
	if st.Uid == 0 {
		return true
	}
	if s := os.Getenv("SUDO_UID"); s != "" {
		if uid, perr := strconv.ParseUint(s, 10, 32); perr == nil && uid != 0 && uint64(st.Uid) == uid {
			return true
		}
	}
	return false
}
