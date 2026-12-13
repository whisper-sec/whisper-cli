//go:build windows

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package whale

import (
	"os"

	"github.com/whisper-sec/whisper-cli/internal/procalive"
)

// processAlive on Windows asks the process object whether it has exited. os.FindProcess
// cannot: it succeeds for an exited process while any handle to it is held. A process this
// caller may not open counts as alive, so a record is believed rather than a true one deleted.
func processAlive(pid int) bool { return procalive.Alive(pid) }

// stopProcess on Windows has no SIGTERM to send, so the holder is killed. The state record
// is cleared by the caller either way, so `funnel off` still ends with the exposure gone
// and the record gone - which is the promise the verb makes.
func stopProcess(pid int) error {
	if pid <= 0 {
		return nil
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	defer p.Release() //nolint:errcheck
	if err := p.Kill(); err != nil && err != os.ErrProcessDone {
		return err
	}
	return nil
}
