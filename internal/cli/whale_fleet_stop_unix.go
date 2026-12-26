// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !windows

package cli

import (
	"os"
	"os/signal"
	"syscall"
	"time"
)

// stopAsUsual ends this process by sig, as if nobody had caught it, so whoever waits for it reads
// the same status as before.
func stopAsUsual(sig os.Signal) {
	s, ok := sig.(syscall.Signal)
	if !ok {
		os.Exit(1)
	}
	signal.Reset(s)
	_ = syscall.Kill(os.Getpid(), s)
	time.Sleep(5 * time.Second) // it arrives before this
	os.Exit(128 + int(s))
}
