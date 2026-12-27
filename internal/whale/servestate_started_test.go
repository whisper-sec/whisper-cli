// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin || linux || windows

package whale

import (
	"os"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/procalive"
)

// A serve record names its holder by pid AND start time, so a pid the system reused for another
// process after the holder exited no longer reads as a live serve.
func TestLive_FencesOnTheHoldersStartTime(t *testing.T) {
	id, ok := selfIdentity()
	if !ok {
		t.Fatal("cannot read this process's identity")
	}
	base := ServeState{Scope: ScopeFleet, PID: os.Getpid()}

	own := base
	own.Started = id.Start
	if !own.Live() {
		t.Fatal("a record naming this process at its own start time reads as dead")
	}
	reused := base
	reused.Started = id.Start + "0"
	if reused.Live() {
		t.Fatal("a live pid that started at another time reads as the record's holder")
	}
	legacy := base
	if !legacy.Live() {
		t.Fatal("a record written before the start time was recorded lost its live holder")
	}
	gone := ServeState{Scope: ScopeFleet, PID: 0x7FFFFFF0, Started: id.Start}
	if gone.Live() {
		t.Fatal("a record whose pid does not exist reads as live")
	}
}

// The serve record and procalive read the same token for the same process, so the session and
// path records' fence and this one agree on who a holder is.
func TestServeAndProcaliveAgreeOnTheStartToken(t *testing.T) {
	id, ok := selfIdentity()
	if !ok {
		t.Fatal("cannot read this process's identity")
	}
	if got := procalive.Self(); got != id.Start {
		t.Fatalf("procalive.Self() = %q, the serve record's start = %q", got, id.Start)
	}
}
