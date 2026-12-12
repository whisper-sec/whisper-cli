// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !windows

package cli

import (
	"runtime"

	"github.com/whisper-sec/whisper-cli/internal/sysexec"
)

// platformOpenBrowser hands url to open on macOS and xdg-open elsewhere. Start, not Run: nothing
// waits on the browser. A missing opener (a headless box without xdg-open) returns an error the
// caller treats as a soft note.
// A variable so a test can stand in for the opener.
var platformOpenBrowser = func(url string) error {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	return sysexec.Command(name, url).Start()
}
