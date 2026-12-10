// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !windows

package resolverprofile

// winPowerShellExe is the full path the Windows applier runs (see powershell_windows.go). Off
// Windows nothing runs it; the argv is built only to be inspected.
func winPowerShellExe() string {
	return `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
}
