// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package privilege

import (
	"sync"

	"golang.org/x/sys/windows"
)

// currentReach is the Windows reach, read once: a process token's user and elevation do not change.
var currentReach = sync.OnceValue(func() Reach {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	local := err == nil && u.User.Sid != nil && u.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
	return classifyWindows(local, tok.IsElevated())
})

// windowsReach: an elevated or LocalSystem token is a reach a process here can hold; uid 0 is not.
const unixReach, windowsReach = false, true
