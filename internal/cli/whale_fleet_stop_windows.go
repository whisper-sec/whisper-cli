// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"os"

	"golang.org/x/sys/windows"
)

// controlCExit is STATUS_CONTROL_C_EXIT, what Windows ends a process with when nobody handles its
// Ctrl-C or the closing of its console.
const controlCExit = 0xC000013A

func stopAsUsual(os.Signal) { windows.ExitProcess(controlCExit) }
