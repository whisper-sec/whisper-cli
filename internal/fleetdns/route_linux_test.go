// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux

package fleetdns

import (
	"strings"
	"testing"
)

// Linux installs no per-domain route (route_linux.go says why), so Install is safe to run here and
// must say so plainly for every domain rather than pretend.
func TestLinuxReportsWhyNoRouteIsInstalled(t *testing.T) {
	d := Install([]string{"zz-whisper-test.internal"})
	if len(d) != 1 || d[0].Install {
		t.Fatalf("Linux writes no route: %+v", d)
	}
	switch d[0].State {
	case StateUnsupported:
		if !strings.Contains(d[0].Note, "socks5h") {
			t.Fatalf("the note must name the path that works: %q", d[0].Note)
		}
	case StateConflict, StateUnknown:
		if d[0].Note == "" {
			t.Fatal("a conflict or an unread host still carries a note")
		}
	default:
		t.Fatalf("unexpected state %q", d[0].State)
	}
}
