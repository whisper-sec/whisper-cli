// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/fleetdns"
)

// The local proxy answers a fleet name from the node's own peer rows
// and never hands it to a resolver or to a dial by name.

func fleetStore() *fleetdns.Store {
	var st fleetdns.Store
	st.Set(fleetdns.NewSnapshot([]string{"acme.internal"},
		map[string]netip.Addr{"db-01": netip.MustParseAddr("2a04:2a01:8000::a1")}))
	return &st
}

func TestAFleetHostBecomesItsSlash128Literal(t *testing.T) {
	d := &netDialer{fleet: fleetStore()}
	got, isFleet, err := d.fleetTarget("DB-01.acme.internal:22")
	if !isFleet || err != nil || got != "[2a04:2a01:8000::a1]:22" {
		t.Fatalf("got %q %v %v", got, err, isFleet)
	}
}

func TestANameOutsideTheFleetGoesOnAsBefore(t *testing.T) {
	d := &netDialer{fleet: fleetStore()}
	for _, target := range []string{"example.com:443", "[2a04:2a01::1]:22", "garbage", "db-01.other.internal:22"} {
		if _, isFleet, _ := d.fleetTarget(target); isFleet {
			t.Fatalf("%s is not a fleet name", target)
		}
	}
	if _, isFleet, _ := (&netDialer{}).fleetTarget("db-01.acme.internal:22"); isFleet {
		t.Fatal("a dialer with no fleet store has no fleet names")
	}
}

func TestAnUnknownFleetHostFailsHereAndNeverReachesTheStack(t *testing.T) {
	// stack is nil: reaching it would panic, which is the proof the name went nowhere else.
	d := &netDialer{fleet: fleetStore()}
	_, err := d.Dial(context.Background(), "nope.acme.internal:22")
	var df *dialFailure
	if !errors.As(err, &df) || df.rep != socksHostUnreachable || !strings.Contains(df.msg, "acme.internal") {
		t.Fatalf("want a host-unreachable dial failure naming the fleet, got %v", err)
	}
}
