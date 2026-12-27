// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !darwin && !windows

package fleetdns

import "testing"

// No route is made on this platform, so two processes may serve at once and no record is kept.
func TestWithoutARouteNobodyIsKeptOutAndNothingIsWritten(t *testing.T) {
	for range 2 {
		c, err := TakeClaim()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Release()
	}
	if err := SaveStanding(Standing{Domains: []string{"acme.internal"}, Hosts: 2}); err != nil {
		t.Fatal(err)
	}
	if s, ok := LoadStanding(); ok {
		t.Fatalf("a record was kept: %+v", s)
	}
	ForgetStanding()
	Forget()
}
