// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin || windows

package fleetdns

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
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
	// The listener's own address binds here.
	srv, err := Listen(ListenAddr, &Store{})
	if err != nil {
		t.Fatalf("the listener cannot bind %s on this system: %v", ListenAddr, err)
	}
	srv.Close()
	<-srv.Done()
}

// The claim on this system: one holder at a time, across processes, free again when it is let go or
// its process is killed, and closed to accounts that are not administrators.
func TestTheClaimOnThisSystem(t *testing.T) {
	if os.Getenv("WHISPER_ROUTE_LIVE") != "1" {
		t.Skip("writes this machine's own whisper directory; set WHISPER_ROUTE_LIVE=1 on a throwaway one")
	}
	c, err := TakeClaim()
	if err != nil {
		t.Fatal(err)
	}
	if out := claimInChild(t, false); !strings.Contains(out, ErrServed.Error()) {
		t.Fatalf("a second process took a held claim: %s", out)
	}
	c.Release()
	c.Release()
	if out := claimInChild(t, true); !strings.Contains(out, "claimed") {
		t.Fatalf("a released claim is free: %s", out)
	}
	// That child was killed with the claim in its hand.
	c, err = TakeClaim()
	if err != nil {
		t.Fatalf("a killed holder still holds: %v", err)
	}
	defer c.Release()
	if err := SaveStanding(Standing{Domains: []string{"acme.internal"}, Hosts: 2}); err != nil {
		t.Fatal(err)
	}
	if s, ok := LoadStanding(); !ok || s.Hosts != 2 {
		t.Fatalf("%+v %v", s, ok)
	}
	everyAccountMayRead(t, filepath.Join(stateDir(), standingFile))
	Forget()
	if _, ok := LoadStanding(); ok {
		t.Fatal("forgotten, and still read")
	}
}

// claimInChild runs TestClaimHelper in a second process and returns its first line. hold keeps the
// child until it is killed here, claim in hand.
func claimInChild(t *testing.T, hold bool) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestClaimHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "WHISPER_CLAIM_HELPER=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line := ""
	for sc := bufio.NewScanner(out); sc.Scan(); {
		if l, ok := strings.CutPrefix(sc.Text(), "claim: "); ok {
			line = l
			break
		}
	}
	if hold {
		_ = cmd.Process.Kill()
	}
	_ = in.Close()
	_, _ = io.Copy(io.Discard, out)
	_ = cmd.Wait()
	return line
}

func TestClaimHelper(t *testing.T) {
	if os.Getenv("WHISPER_CLAIM_HELPER") != "1" {
		t.Skip("the child of TestTheClaimOnThisSystem")
	}
	if _, err := TakeClaim(); err != nil {
		fmt.Println("\nclaim: " + err.Error())
	} else {
		fmt.Println("\nclaim: claimed")
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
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
