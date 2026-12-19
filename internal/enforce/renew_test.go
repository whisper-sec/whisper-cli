// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/wgtun"
)

func TestRenewedConfigKeepsTheAddressAndTheKey(t *testing.T) {
	cur := wgtun.Config{Address: tSelf, PrivateKeyHex: "aa", ServerPublicKeyHex: "s1", Endpoint: "[2001:db8::1]:51820", Keepalive: 25}
	resolve := func(s string) (string, error) { return "[2001:db8::2]:51826", nil }
	fresh := wgtun.Config{Address: tSelf, ServerPublicKeyHex: "s2", Endpoint: "ns2.example:51826",
		Peers: []wgtun.Peer{{PublicKeyHex: "p"}}}
	got, err := renewedConfig(cur, fresh, resolve)
	if err != nil {
		t.Fatal(err)
	}
	if got.PrivateKeyHex != "aa" || got.ServerPublicKeyHex != "s2" || got.Endpoint != "[2001:db8::2]:51826" {
		t.Fatalf("renewed config %+v", got)
	}
	if got.Peers != nil || got.Keepalive != 25 {
		t.Fatal("direct peers stay off, and the keepalive carries over")
	}
	fresh.PrivateKeyHex = "bb"
	if got, _ := renewedConfig(cur, fresh, resolve); got.PrivateKeyHex != "bb" {
		t.Fatal("a key the control plane minted replaces ours")
	}
}

func TestRenewedConfigRefusesAMovedAddressOrAnEmptyAnswer(t *testing.T) {
	cur := wgtun.Config{Address: tSelf, PrivateKeyHex: "aa"}
	ok := func(s string) (string, error) { return s, nil }
	if _, err := renewedConfig(cur, wgtun.Config{Address: tRemote6, ServerPublicKeyHex: "s", Endpoint: "e:1"}, ok); err == nil {
		t.Fatal("a different /128 must be refused")
	}
	if _, err := renewedConfig(cur, wgtun.Config{Address: tSelf}, ok); err == nil {
		t.Fatal("an answer with no peer key or endpoint must be refused")
	}
	bad := func(string) (string, error) { return "", errors.New("nxdomain") }
	if _, err := renewedConfig(cur, wgtun.Config{Address: tSelf, ServerPublicKeyHex: "s", Endpoint: "e:1"}, bad); err == nil {
		t.Fatal("an unresolvable endpoint must be refused")
	}
}

// A refusal waits the longest at once; anything else keeps the doubling.
func TestARefusedRenewalWaitsTheLongestAtOnce(t *testing.T) {
	max := 5 * time.Minute
	if w, n := nextRenewBackoff(30*time.Second, max, fmt.Errorf("x: %w", ErrRenewRefused)); w != max || n != max {
		t.Fatalf("refused: wait %v next %v", w, n)
	}
	if w, n := nextRenewBackoff(30*time.Second, max, errors.New("timeout")); w != 30*time.Second || n != time.Minute {
		t.Fatalf("transient: wait %v next %v", w, n)
	}
	if w, n := nextRenewBackoff(4*time.Minute, max, nil); w != 4*time.Minute || n != max {
		t.Fatalf("capped: wait %v next %v", w, n)
	}
}

func TestSamePeerIsOneEndpointAndOneServerKey(t *testing.T) {
	a := wgtun.Config{Endpoint: "198.51.100.7:51820", ServerPublicKeyHex: "aa"}
	if !samePeer(a, a) {
		t.Fatal("a configuration is its own peer")
	}
	b := a
	b.Endpoint = "203.0.113.9:51820"
	c := a
	c.ServerPublicKeyHex = "bb"
	if samePeer(a, b) || samePeer(a, c) {
		t.Fatal("another endpoint or another server key is another peer")
	}
}

func TestRenewedConfigResolvesEveryNodeAndDropsOnlyBadAlternates(t *testing.T) {
	cur := wgtun.Config{Address: tSelf, PrivateKeyHex: "aa", Keepalive: 25}
	resolve := func(s string) (string, error) {
		if strings.HasPrefix(s, "bad") {
			return "", errors.New("nxdomain")
		}
		return "[2001:db8::" + s[:1] + "]:51826", nil
	}
	fresh := wgtun.Config{Address: tSelf, ServerPublicKeyHex: "s1", Endpoint: "1.example:51826",
		Nodes: []wgtun.Node{{Endpoint: "bad.example:1", ServerPublicKeyHex: "s3"}, {Endpoint: "2.example:51826", ServerPublicKeyHex: "s2"}}}
	got, err := renewedConfig(cur, fresh, resolve)
	if err != nil {
		t.Fatal(err)
	}
	want := []wgtun.Node{{Endpoint: "[2001:db8::1]:51826", ServerPublicKeyHex: "s1"}, {Endpoint: "[2001:db8::2]:51826", ServerPublicKeyHex: "s2"}}
	if fmt.Sprint(got.Nodes) != fmt.Sprint(want) || got.Endpoint != want[0].Endpoint {
		t.Fatalf("nodes %v endpoint %s", got.Nodes, got.Endpoint)
	}
	fresh.Endpoint = "bad.primary:1"
	if _, err := renewedConfig(cur, fresh, resolve); err == nil {
		t.Fatal("a primary that does not resolve is still an error")
	}
}

func TestKeepActiveNode(t *testing.T) {
	a := wgtun.Node{Endpoint: "a:1", ServerPublicKeyHex: "ka"}
	b := wgtun.Node{Endpoint: "b:1", ServerPublicKeyHex: "kb"}
	onB := wgtun.Config{Address: tSelf}.WithNode(b)
	answer := wgtun.Config{Address: tSelf, Nodes: []wgtun.Node{a, b}}.WithNode(a)
	got, ok := keepActiveNode(onB, answer)
	if !ok || got.Primary() != b || len(got.Nodes) != 2 {
		t.Fatalf("the active node is kept when the answer still names it: %v %v", got.Primary(), ok)
	}
	if _, ok := keepActiveNode(onB, wgtun.Config{Address: tSelf}.WithNode(a)); ok {
		t.Fatal("an answer that no longer names the active node is followed")
	}
	// Same key, different endpoint is a different node.
	moved := wgtun.Config{Address: tSelf}.WithNode(wgtun.Node{Endpoint: "b:2", ServerPublicKeyHex: "kb"})
	if _, ok := keepActiveNode(onB, moved); ok {
		t.Fatal("a node is its endpoint and its key together")
	}
}
