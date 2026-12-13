//go:build windows

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import "github.com/whisper-sec/whisper-cli/internal/procalive"

// processIsAlive on Windows asks the process object whether it has exited. os.FindProcess
// cannot: it succeeds for an exited process while any handle to it is held. A process this
// caller may not open counts as alive, so a record is believed rather than a true one deleted.
func processIsAlive(pid int) bool { return procalive.Alive(pid) }
