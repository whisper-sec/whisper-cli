// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin

package fleetdns

import (
	"os"
	"path/filepath"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// macOS: one resolver file per domain under /etc/resolver, the per-domain mechanism the system
// resolver reads (resolver(5)). No program is run: the evidence is the files themselves.

const darwinResolverDir = "/etc/resolver"

// ListenAddr is where this platform's listener binds.
const ListenAddr = DarwinListen

// Install decides and applies the routes for domains, and removes our own routes for domains that
// no longer answer. It never touches a file without Marker.
func Install(domains []string) []Decision {
	ev := darwinGather()
	decisions := Decide(domains, ev)
	elevated := privilege.Current() == privilege.Root
	for i, d := range decisions {
		if !d.Install {
			continue
		}
		if !elevated {
			decisions[i].Install, decisions[i].State = false, StateNeedsAdmin
			decisions[i].Note = "names: a route for " + d.Domain + " needs root; run the whale service as installed"
			continue
		}
		content, err := DarwinResolverFile(ListenAddr)
		if err == nil {
			err = os.MkdirAll(darwinResolverDir, 0o755)
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(darwinResolverDir, d.Domain), []byte(content), 0o644)
		}
		if err != nil {
			decisions[i].State, decisions[i].Note = StateFailed, "names: the route for "+d.Domain+" could not be written: "+err.Error()
		}
	}
	if elevated && ev.Unread == "" {
		for _, r := range Stale(domains, ev) {
			_ = os.Remove(filepath.Join(darwinResolverDir, r.Domain))
		}
	}
	return decisions
}

// Remove removes every route of ours and names the domains. A process that is not root could not
// have installed one, and touches nothing.
func Remove(inUse func() bool) ([]string, error) {
	if privilege.Current() != privilege.Root {
		return nil, nil
	}
	return removeOurs(darwinGather(), inUse, func(domain string) error {
		return os.Remove(filepath.Join(darwinResolverDir, domain))
	})
}

func darwinGather() Evidence {
	files := map[string]string{}
	entries, err := os.ReadDir(darwinResolverDir)
	if err != nil && !os.IsNotExist(err) {
		return Evidence{Unread: darwinResolverDir}
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, rerr := os.ReadFile(filepath.Join(darwinResolverDir, e.Name()))
		if rerr != nil {
			return Evidence{Unread: filepath.Join(darwinResolverDir, e.Name())}
		}
		files[e.Name()] = string(b)
	}
	rc, _ := os.ReadFile("/etc/resolv.conf") // absent is an empty search list, not a fault
	return DarwinEvidence(files, string(rc))
}
