// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin

package enforce

import (
	"os/signal"
	"syscall"
)

// ignoreSignal ignores s for the duration of a terminal handover and reports whether it was
// already ignored, so restoreSignal does not undo a caller's own choice.
func ignoreSignal(s syscall.Signal) bool {
	was := signal.Ignored(s)
	signal.Ignore(s)
	return was
}

func restoreSignal(s syscall.Signal, wasIgnored bool) {
	if !wasIgnored {
		signal.Reset(s)
	}
}
