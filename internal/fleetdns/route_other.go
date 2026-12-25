// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !darwin && !linux && !windows

package fleetdns

// ListenAddr is where this platform's listener binds.
const ListenAddr = LinuxListen

// Install reports that this platform gets no per-domain route.
func Install(domains []string) []Decision {
	decisions := Decide(domains, Evidence{})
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
