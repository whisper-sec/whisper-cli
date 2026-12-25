// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux

package fleetdns

import "os"

// Linux: systemd-resolved routes a domain only through a LINK, and the userspace tunnel has no
// link; a global route would add the listener to the global server set for every name. Until a
// link-scoped route ships, a Linux member resolves fleet names through the whisper proxy and the
// box resolver, and status says exactly that. The conflict check still runs, so a host whose own
// search list already uses the domain is reported as such.

// ListenAddr is where this platform's listener binds.
const ListenAddr = LinuxListen

// Install reports, per domain, why no route is installed on this platform.
func Install(domains []string) []Decision {
	rc, err := os.ReadFile("/etc/resolv.conf")
	ev := Evidence{SearchDomains: ParseResolvConfSearch(string(rc))}
	if err != nil && !os.IsNotExist(err) {
		ev.Unread = "/etc/resolv.conf"
	}
	decisions := Decide(domains, ev)
	for i, d := range decisions {
		if d.Install {
			decisions[i].Install, decisions[i].State = false, StateUnsupported
			decisions[i].Note = routeUnsupportedNote(d.Domain)
		}
	}
	return decisions
}

// Remove has nothing to remove: this platform gets no route.
func Remove(func() bool) ([]string, error) { return nil, nil }
