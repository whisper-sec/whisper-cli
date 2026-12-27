// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

type lineOnly struct{}

func (lineOnly) Line(string, time.Time) string { return "" }

// TestABuildWithoutThePairHookRunsATunnel: with nothing to wrap the bind, a tunnel comes up, and a peer that brings a
// pre-shared key is added, given a new key and removed, with the device holding each key in between.
func TestABuildWithoutThePairHookRunsATunnel(t *testing.T) {
	was := newPairHook
	newPairHook = nil
	t.Cleanup(func() { newPairHook = was })

	own, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	box, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	far, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	farHex, _ := keyBase64ToHex(far.PublicKeyBase64)
	cfg, err := FromWgQuick(box.PublicKeyBase64, "[::1]:9", "2001:db8:4::18", "", "", "", own.PrivateKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	for name, keys := range map[string]PairKeys{"no exchange": nil, "an exchange without its hook": lineOnly{}} {
		t.Run(name, func(t *testing.T) {
			tun, err := Start(cfg, Options{HealthInterval: time.Hour, PairKeys: keys})
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			t.Cleanup(tun.Stop)
			if tun.tap != nil {
				t.Fatalf("the bind is wrapped by a %T", tun.tap)
			}
			row := Peer{Address: netip.MustParseAddr("2001:db8:4::19"), PublicKeyHex: farHex, Endpoint: "[::1]:7"}
			for _, psk := range []string{pskA, pskB} {
				row.PresharedKeyHex = psk
				if err := tun.SetDirectPeers([]Peer{row}); err != nil {
					t.Fatalf("SetDirectPeers: %v", err)
				}
				if dump := mustDump(t, tun); !strings.Contains(dump, "preshared_key="+psk) {
					t.Fatalf("the device does not hold the key it was given:\n%s", redactPSK(dump))
				}
			}
			if err := tun.SetDirectPeers(nil); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(mustDump(t, tun), farHex) || tun.pskFor(farHex) != "" {
				t.Fatal("the removed peer or its key is still held")
			}
		})
	}
}
