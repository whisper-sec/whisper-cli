// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"errors"
	"os/exec"
	"runtime"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
	"github.com/whisper-sec/whisper-cli/internal/sysexec"
)

// errBrowserWhilePrivileged is openBrowser's answer when the process is privileged. The device
// flow prints the URL either way, so the caller only has to say why no browser came up.
var errBrowserWhilePrivileged = errors.New("not opening a browser as root")

// browserPrivileged reports whether openBrowser must stand down. A variable so a test can model
// a root run without being root.
var browserPrivileged = privilege.BeyondUserReach

// openBrowser makes a BEST-EFFORT attempt to open url in the user's default browser. It
// NEVER blocks (it does not wait for the browser to exit) and NEVER errors fatally -
// failure is fine: the device flow always also prints the URL + code on stderr so the
// user can open it by hand (Postel: zero needless friction, graceful degradation). The
// returned error is purely informational for callers that want to log a soft note.
//
// As root it opens nothing. xdg-open and open pick the program to run from the invoking user's
// own handler settings (mimeapps.list, $BROWSER, LaunchServices), and a root process does not run
// a program chosen by those settings. The URL on stderr is the whole of what the user needs.
func openBrowser(url string) error {
	if url == "" {
		return nil
	}
	if browserPrivileged() {
		return errBrowserWhilePrivileged
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = sysexec.Command("open", url)
	case "windows":
		// `cmd /c start "" <url>` - the empty "" is the (ignored) window title so a URL
		// with characters cmd would treat as a title is not swallowed.
		cmd = sysexec.Command("cmd", "/c", "start", "", url)
	default: // linux, *bsd, etc.
		cmd = sysexec.Command("xdg-open", url)
	}
	// Start, don't Run: we don't want to wait on the browser process. A missing opener
	// (e.g. headless box without xdg-open) simply returns an error we ignore upstream.
	return cmd.Start()
}
