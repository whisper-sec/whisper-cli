// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"encoding/base64"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/wgtun"
)

func wgResult(extraCols []string, extra ...any) *client.Result {
	k1 := base64.StdEncoding.EncodeToString(append(make([]byte, 31), 1))
	cols := append([]string{"tier", "server_public_key", "endpoint", "address", "dns"}, extraCols...)
	row := append([]any{"wireguard", k1, "ns1.example:51826", "2a04:2a01:9::abcd", "2a04:2a01:0:53::1"}, extra...)
	return &client.Result{Columns: cols, Rows: [][]any{row}}
}

// An answer with one endpoint and no node list is the single-endpoint tunnel.
func TestWireGuardConfigWithoutANodeListIsTheSingleEndpoint(t *testing.T) {
	ce, err := parseConnectEnvelope(wgResult(nil))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := wireGuardConfig(ce, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Nodes != nil || len(cfg.AllNodes()) != 1 || cfg.Endpoint != "ns1.example:51826" {
		t.Fatalf("nodes %v endpoint %s", cfg.Nodes, cfg.Endpoint)
	}
}

// An answer that lists every node's endpoint, in any of the shapes the server may send,
// teaches the tunnel its alternates.
func TestWireGuardConfigReadsTheNodeList(t *testing.T) {
	k2 := base64.StdEncoding.EncodeToString(append(make([]byte, 31), 2))
	for name, res := range map[string]*client.Result{
		"objects": wgResult([]string{"endpoints"}, []any{
			map[string]any{"endpoint": "ns1.example:51826", "server_public_key": base64.StdEncoding.EncodeToString(append(make([]byte, 31), 1))},
			map[string]any{"endpoint": "ns2.example:51826", "server_public_key": k2},
		}),
		"json text": wgResult([]string{"endpoints"}, `[{"endpoint":"ns2.example:51826","server_public_key":"`+k2+`"}]`),
		"nodes alias": wgResult([]string{"nodes"}, []any{
			map[string]any{"endpoint": "ns2.example:51826", "public_key": k2},
		}),
	} {
		ce, err := parseConnectEnvelope(res)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		cfg, err := wireGuardConfig(ce, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		all := cfg.AllNodes()
		hex2, _ := wgtun.PrivateKeyBase64ToHex(k2) // the same base64-to-hex for any 32-byte key
		if len(all) != 2 || all[0] != cfg.Primary() || all[1].Endpoint != "ns2.example:51826" || all[1].ServerPublicKeyHex != hex2 {
			t.Fatalf("%s: nodes %v", name, all)
		}
	}
}

func TestWireGuardConfigIgnoresAnUnusableNodeList(t *testing.T) {
	ce, err := parseConnectEnvelope(wgResult([]string{"endpoints"}, []any{map[string]any{"endpoint": "x:1", "server_public_key": "junk"}, 7}))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := wireGuardConfig(ce, nil)
	if err != nil || cfg.Nodes != nil {
		t.Fatalf("a node list it cannot use leaves the primary alone: %v %v", cfg.Nodes, err)
	}
}
