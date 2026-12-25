// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin || windows

package fleetdns

import (
	"os"
	"slices"
	"testing"
)

// The route, on the system it is for: installed, read back from the system's own settings, kept
// while it is served, and removed. It changes the machine's resolver settings, so it runs only
// where WHISPER_ROUTE_LIVE=1 says the machine is a throwaway one (CI's hosted runners), and there
// it must be elevated: a refusal is a failure, not a skip.
func TestTheRouteOnThisSystem(t *testing.T) {
	if os.Getenv("WHISPER_ROUTE_LIVE") != "1" {
		t.Skip("changes this machine's resolver settings; set WHISPER_ROUTE_LIVE=1 on a throwaway one")
	}
	const domain = "whisper-route-live.internal"
	free := func() bool { return false }
	t.Cleanup(func() { _, _ = Remove(free) })

	for i := 0; i < 2; i++ { // the second time finds its own route and is no conflict
		d := Install([]string{domain})
		if len(d) != 1 || d[0].State != StateRouted {
			t.Fatalf("install %d: %+v", i+1, d)
		}
		if n := liveRoutes(t, domain); n != 1 {
			t.Fatalf("install %d: %d routes for %s, want 1", i+1, n, domain)
		}
	}
	if removed, err := Remove(func() bool { return true }); err == nil || removed != nil || liveRoutes(t, domain) != 1 {
		t.Fatalf("a served route must stay: %v %v", removed, err)
	}
	if removed, err := Remove(free); err != nil || !slices.Contains(removed, domain) || liveRoutes(t, domain) != 0 {
		t.Fatalf("remove: %v %v, %d left", removed, err, liveRoutes(t, domain))
	}
	// Leaving the fleet while the process runs takes the other path: an emptied set.
	Install([]string{domain})
	Install(nil)
	if n := liveRoutes(t, domain); n != 0 {
		t.Fatalf("%d routes left after the emptied set", n)
	}
	// The listener's own address binds here, and reads as in use only while it is held.
	srv, err := Listen(ListenAddr, &Store{})
	if err != nil {
		t.Fatalf("the listener cannot bind %s on this system: %v", ListenAddr, err)
	}
	if !ListenerInUse() {
		t.Fatal("a bound listener reads as free")
	}
	srv.Close()
	if ListenerInUse() {
		t.Fatal("a closed listener reads as in use")
	}
}

func liveRoutes(t *testing.T, domain string) int {
	t.Helper()
	ev := liveGather()
	if ev.Unread != "" {
		t.Fatalf("could not read %s", ev.Unread)
	}
	n := 0
	for _, r := range ev.Routes {
		if r.Ours && norm(r.Domain) == domain {
			n++
		}
	}
	return n
}
