// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package resolverprofile

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// winPowerShellExe is Windows PowerShell by its full path, under the Windows directory as the
// system reports it, never from PATH or the environment. The applier runs it
// elevated, and an elevated shell inherits the account's own PATH, where a powershell.exe the
// unelevated half dropped (in %LOCALAPPDATA%\Microsoft\WindowsApps, say) would be found.
func winPowerShellExe() string {
	dir, err := windows.GetSystemWindowsDirectory()
	if err != nil || dir == "" {
		// No Windows directory to name means no PowerShell to trust: an absolute path that
		// does not exist fails the start with a clear error rather than searching PATH.
		dir = `C:\Windows`
	}
	return filepath.Join(dir, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}
