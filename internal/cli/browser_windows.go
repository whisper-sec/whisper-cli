// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package cli

import (
	"golang.org/x/sys/windows"
)

// platformOpenBrowser asks the Windows shell to open url with the user's registered handler for
// its scheme, which for https is their default browser.
//
// It used to run `cmd /c start "" <url>`. Go quotes an argument only when it holds a space or a
// quote, so a URL with an `&` and no space reached cmd.exe bare, and cmd.exe ran what followed
// the `&` as a second command. ShellExecute takes the URL as one string and parses no command
// line, so there is nothing to split. rundll32 url.dll,FileProtocolHandler would have avoided
// cmd.exe as well, but it is a known living-off-the-land launch, and the sensor this binary
// ships flags exactly that command line (proc_creation_win_rundll32_susp_activity).
var platformOpenBrowser = shellOpen

// shellOpen is ShellExecute's "open" verb on target. It returns once the shell has handed the
// target to its handler, not when the browser exits.
func shellOpen(target string) error {
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL)
}
