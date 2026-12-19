// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"encoding/base64"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

func b64(hexKey string) string {
	raw, _ := hex.DecodeString(hexKey)
	return base64.StdEncoding.EncodeToString(raw)
}

func TestParseNodesAcceptsEveryShape(t *testing.T) {
	p := nodeA
	kb := nodeB.ServerPublicKeyHex
	sameKey := func(ep string) Node { return Node{Endpoint: ep, ServerPublicKeyHex: p.ServerPublicKeyHex} }
	for name, c := range map[string]struct {
		raw  any
		want []Node
	}{
		"absent (a server that never sends the list)": {nil, nil},
		"empty string":               {"", nil},
		"only the primary":           {[]any{p.Endpoint}, nil},
		"string list shares the key": {[]any{"ns2.example:51826"}, []Node{p, sameKey("ns2.example:51826")}},
		"go string slice":            {[]string{"ns2.example:51826"}, []Node{p, sameKey("ns2.example:51826")}},
		"comma separated":            {"ns2.example:51826, ns3.example:51826", []Node{p, sameKey("ns2.example:51826"), sameKey("ns3.example:51826")}},
		"objects with base64 keys": {[]any{
			map[string]any{"endpoint": p.Endpoint, "server_public_key": b64(p.ServerPublicKeyHex)},
			map[string]any{"endpoint": nodeB.Endpoint, "server_public_key": b64(kb)},
		}, []Node{p, nodeB}},
		"objects with hex keys and the alternate names": {[]any{
			map[string]any{"wg_endpoint": nodeB.Endpoint, "public_key": strings.ToUpper(kb)},
		}, []Node{p, nodeB}},
		"one object":       {map[string]any{"endpoint": nodeB.Endpoint, "server_public_key": b64(kb)}, []Node{p, nodeB}},
		"json text":        {`[{"endpoint":"` + nodeB.Endpoint + `","server_public_key":"` + b64(kb) + `"}]`, []Node{p, nodeB}},
		"json string list": {`["ns2.example:51826"]`, []Node{p, sameKey("ns2.example:51826")}},
		"bad key skipped, not fatal": {[]any{
			map[string]any{"endpoint": "bad.example:1", "server_public_key": "not-a-key"},
			map[string]any{"endpoint": nodeB.Endpoint, "server_public_key": b64(kb)},
		}, []Node{p, nodeB}},
		"no endpoint skipped":    {[]any{map[string]any{"server_public_key": b64(kb)}}, nil},
		"duplicates once":        {[]any{"ns2.example:51826", "ns2.example:51826", p.Endpoint}, []Node{p, sameKey("ns2.example:51826")}},
		"wrong types ignored":    {[]any{42, true, nil}, nil},
		"malformed json ignored": {`[{"endpoint":`, nil},
		"a number":               {3.5, nil},
	} {
		if got := ParseNodes(c.raw, p); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}

func TestParseNodesWithoutAPrimaryKeyNeedsExplicitKeys(t *testing.T) {
	p := Node{Endpoint: "ns1.example:51826"} // the primary had no usable key
	if got := ParseNodes([]any{"ns2.example:51826"}, p); got != nil {
		t.Fatalf("a node with no key cannot be used: %v", got)
	}
}

func TestConfigNodeHelpers(t *testing.T) {
	c := Config{Endpoint: nodeA.Endpoint, ServerPublicKeyHex: nodeA.ServerPublicKeyHex, Keepalive: 25,
		Nodes: []Node{nodeA, nodeB, nodeB, {Endpoint: "x"}}}
	if got := c.AllNodes(); !reflect.DeepEqual(got, []Node{nodeA, nodeB}) {
		t.Fatalf("AllNodes %v", got)
	}
	if (Config{Endpoint: nodeA.Endpoint, ServerPublicKeyHex: nodeA.ServerPublicKeyHex}).AllNodes()[0] != nodeA {
		t.Fatal("a config with no Nodes is its primary alone")
	}
	moved := c.WithNode(nodeB)
	if moved.Primary() != nodeB || moved.Keepalive != 25 || len(moved.Nodes) != 4 {
		t.Fatalf("WithNode %+v", moved)
	}
	if !c.HasNode(nodeB) || c.HasNode(nodeC) {
		t.Fatal("HasNode")
	}
	if strings.Contains(UAPIConfig(c), nodeB.ServerPublicKeyHex) {
		t.Fatal("alternates are never installed as extra peers: one box peer holds ::/0")
	}
}
