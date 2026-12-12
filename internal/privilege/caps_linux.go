// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux

package privilege

import (
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// effectiveCaps is the process's effective capability set, read once. /proc/self/status is the
// thread group's own view; where /proc is not mounted (a bare chroot) capget answers instead. ok is
// false only when neither can be read, and then the set counts as empty: euid still decides root.
//
// Read once because secfile asks on every file operation. A process that later drops a capability
// keeps being treated as holding it, which only ever errs toward the careful path.
var effectiveCaps = sync.OnceValues(func() (uint64, bool) {
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		if caps, ok := parseCapEff(b); ok {
			return caps, true
		}
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return 0, false
	}
	return uint64(data[1].Effective)<<32 | uint64(data[0].Effective), true
})

// capsPossible: Linux processes can hold effective capabilities.
const capsPossible = true
