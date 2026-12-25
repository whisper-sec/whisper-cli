// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay

import (
	"context"
	"testing"
	"time"
)

// A socket error that lasts must not spin a core: the pause doubles up to a second, a good read starts
// it over, and a relay that is stopping does not wait it out.
func TestReadFault_BacksOffResetsAndEndsWithTheRelay(t *testing.T) {
	var f readFault
	for _, want := range []time.Duration{1, 2, 4, 8} {
		if !f.wait(context.Background()) || f.pause != want*time.Millisecond {
			t.Fatalf("pause %v, want %v ms", f.pause, int(want))
		}
	}
	f.reset()
	if !f.wait(context.Background()) || f.pause != time.Millisecond {
		t.Fatalf("after a good read the pause starts over, got %v", f.pause)
	}
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 12; i++ {
		if f.wait(stopped) && f.pause > 100*time.Millisecond {
			t.Fatal("a stopping relay waited out its pause")
		}
	}
	if f.pause != maxReadPause {
		t.Fatalf("the pause is capped at %v, got %v", maxReadPause, f.pause)
	}
}
