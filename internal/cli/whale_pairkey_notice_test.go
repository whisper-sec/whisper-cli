// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestABuildWithoutPairKeysSaysSoOnce: a tunnel that reconnects ten times says the line once, and --quiet
// (no logf) neither prints it nor uses it up.
func TestABuildWithoutPairKeysSaysSoOnce(t *testing.T) {
	var said []string
	logf := func(format string, args ...any) { said = append(said, fmt.Sprintf(format, args...)) }
	var n onceNotice
	n.say(nil)
	for range 10 {
		n.say(logf)
	}
	want := "This build sets no extra pre-shared key between direct peers; the official whisper binary agrees on one with peers that can. " +
		"The tunnel is encrypted either way."
	if !slices.Equal(said, []string{want}) {
		t.Fatalf("said %q", said)
	}
}

// TestConnectSaysTheLineOnlyWithoutPairKeys: the line hangs on the hook that makes the exchange, so a build
// that has pair keys never says it has none.
func TestConnectSaysTheLineOnlyWithoutPairKeys(t *testing.T) {
	src, err := os.ReadFile("connect_core.go")
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Join(strings.Fields(string(src)), " ")
	if !strings.Contains(body, "if startPairKeys != nil { pairKeys = startPairKeys(cfg.Address) opts.PairKeys, opts.Relays = pairKeys, pairKeys.relays() } "+
		"else { noPairKeyNotice.say(logf) }") {
		t.Fatal("connect no longer ties the no-pair-key line to the build's missing exchange")
	}
}
