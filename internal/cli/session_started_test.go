// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin || linux || windows

package cli

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/procalive"
)

// A session record whose pid is alive but started at another time than the record says belongs
// to a holder that exited and whose pid was reused: it is not a session to route through, and it
// is not a holder without a proxy either.
func TestASessionRecordWhosePidWasReusedIsNotASession(t *testing.T) {
	alive := func(int) bool { return true }
	savedAlive := holderAlive
	holderAlive = func(int) bool { return true }
	t.Cleanup(func() { holderAlive = savedAlive })

	own := sessionRecord{Addr: "2a04:2a01::4", Tier: "wireguard", Port: 4, TunnelState: tunnelUp,
		PID: os.Getpid(), Started: procalive.Self()}
	reused := own
	reused.Addr, reused.Port, reused.Started = "2a04:2a01::5", 5, procalive.Self()+"0"

	if port, _ := pickSSHVia([]sessionRecord{reused}, alive); port != 0 {
		t.Fatalf("picked %d: a reused pid's record was routed through", port)
	}
	if port, _ := pickSSHVia([]sessionRecord{reused, own}, alive); port != 4 {
		t.Fatalf("picked %d, want the holder's own record", port)
	}
	legacy := own
	legacy.Started = ""
	if port, _ := pickSSHVia([]sessionRecord{legacy}, alive); port != 4 {
		t.Fatalf("picked %d: a record written before the start time existed lost its live holder", port)
	}
	between := sessionRecord{PID: os.Getpid(), Started: procalive.Self(), NoProxy: true, ReconnectingAt: time.Now()}
	if !heldWithoutProxy(between) {
		t.Fatal("the holder's own record between sessions does not read as held")
	}
	between.Started += "0"
	if heldWithoutProxy(between) {
		t.Fatal("a reused pid reads as a holder without a proxy")
	}
}

// The field round-trips under its JSON name and is left out when empty, so an older reader and
// an older record both stay compatible.
func TestSessionRecordStartedRoundTrips(t *testing.T) {
	b, err := json.Marshal(sessionRecord{PID: 7, Started: "123"})
	if err != nil {
		t.Fatal(err)
	}
	var back sessionRecord
	if err := json.Unmarshal(b, &back); err != nil || back.Started != "123" {
		t.Fatalf("round trip: %v %+v", err, back)
	}
	b, _ = json.Marshal(sessionRecord{PID: 7})
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if _, ok := m["started"]; ok {
		t.Fatalf("an empty start time was written: %s", b)
	}
}
