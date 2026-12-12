// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// errBrowserWhilePrivileged is openBrowser's answer when the process is privileged. The device
// flow prints the URL either way, so the caller only has to say why no browser came up.
var errBrowserWhilePrivileged = errors.New("not opening a browser with elevated rights")

// errBrowserURLRefused is openBrowser's answer for a URL it will not hand to the platform's
// opener. The URL is still printed, so the user can open it by hand.
var errBrowserURLRefused = errors.New("not opening a browser for this URL")

// browserPrivileged reports whether openBrowser must stand down. A variable so a test can model
// a root run without being root.
var browserPrivileged = privilege.BeyondUserReach

// openBrowser makes a BEST-EFFORT attempt to open url in the user's default browser. It
// NEVER blocks (it does not wait for the browser to exit) and NEVER errors fatally -
// failure is fine: the device flow always also prints the URL + code on stderr so the
// user can open it by hand (Postel: zero needless friction, graceful degradation). The
// returned error is purely informational for callers that want to log a soft note.
//
// With elevated rights it opens nothing: as root, with capabilities, elevated on Windows or as
// LocalSystem. xdg-open, open and the Windows shell pick the program to run from the invoking
// user's own handler settings (mimeapps.list, $BROWSER, LaunchServices, the per-user URL
// associations), and a privileged process does not run a program chosen by those settings. The
// URL on stderr is the whole of what the user needs.
//
// The URL comes from the server's device-flow answer, so it is checked before any opener sees it
// (browserURL): http or https with a host, and nothing a command line could split on. The opener
// itself is per platform (platformOpenBrowser); on Windows it is the shell's own URL open, with no
// command interpreter in between.
func openBrowser(url string) error {
	if url == "" {
		return nil
	}
	if browserPrivileged() {
		return errBrowserWhilePrivileged
	}
	if err := browserURL(url); err != nil {
		return err
	}
	return platformOpenBrowser(url)
}

// browserURL accepts only what a browser is for: an absolute http or https URL with a host, made
// of printable characters with no space and no double quote. Anything else (a file path, a
// file: or javascript: URL, an argument that starts with "-", a value with a quote or a control
// character) would reach a program other than the browser, or reach it split, so it is refused.
// A real device-flow URL is always https and percent-encoded, so nothing a server legitimately
// sends is refused.
func browserURL(raw string) error {
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c <= ' ' || c == 0x7f || c == '"' {
			return fmt.Errorf("%w: it holds a space, a quote or a control character", errBrowserURLRefused)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", errBrowserURLRefused, err)
	}
	if s := strings.ToLower(u.Scheme); s != "https" && s != "http" {
		return fmt.Errorf("%w: the scheme is %q, not https", errBrowserURLRefused, u.Scheme)
	}
	if u.Host == "" || u.Opaque != "" {
		return fmt.Errorf("%w: it names no host", errBrowserURLRefused)
	}
	return nil
}
