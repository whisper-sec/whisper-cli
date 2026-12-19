// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"encoding/hex"
	"encoding/json"
	"strings"
)

// Node is one Whisper box a Tier-1 tunnel can terminate on: its UDP endpoint and its
// WireGuard public key. Every node holds the agent's peer, so a tunnel whose box goes
// silent can hand-shake with another one on its own, with no op:connect in between.
type Node struct {
	Endpoint           string // host:port, or the resolved ip:port once a tunnel holds it
	ServerPublicKeyHex string // the node's wg-agents public key, hex
}

// valid reports a node a device can be pointed at.
func (n Node) valid() bool {
	return strings.TrimSpace(n.Endpoint) != "" && strings.TrimSpace(n.ServerPublicKeyHex) != ""
}

// Primary is the node the connect answer named first: Config.Endpoint and its key.
func (c Config) Primary() Node {
	return Node{Endpoint: c.Endpoint, ServerPublicKeyHex: c.ServerPublicKeyHex}
}

// AllNodes is every node the tunnel may use, the primary first and each one once. A Config
// with no Nodes (every server before) is the primary alone, which is exactly the old
// single-endpoint tunnel.
func (c Config) AllNodes() []Node {
	return mergeNodes(c.Primary(), c.Nodes)
}

// WithNode is the configuration pointed at n: the same identity, key and keepalive, with n as
// the box peer. The node list is kept, so a later move can go on from there.
func (c Config) WithNode(n Node) Config {
	c.Endpoint = n.Endpoint
	c.ServerPublicKeyHex = n.ServerPublicKeyHex
	return c
}

// HasNode reports whether n is one of the configuration's nodes.
func (c Config) HasNode(n Node) bool {
	for _, m := range c.AllNodes() {
		if m == n {
			return true
		}
	}
	return false
}

// ParseNodes reads the connect answer's node list liberally, Postel's way, because
// the nodes field may take any of these shapes. It accepts:
//
//   - nil or "" (a server that does not send the field): no alternates
//   - a list of "host:port" strings, each sharing the primary's key
//   - a list of objects {endpoint, server_public_key} (also "public_key", "wg_endpoint")
//   - the same list as JSON text, or a comma- or space-separated string of endpoints
//
// Keys may be base64 (the wire form) or hex. An entry it cannot use is skipped, never fatal:
// the primary alone is always a working tunnel. The result starts with primary, holds each
// node once, and is nil when there is nothing beyond the primary.
func ParseNodes(raw any, primary Node) []Node {
	var out []Node
	add := func(ep, key string) {
		ep = strings.TrimSpace(ep)
		key = strings.TrimSpace(key)
		if ep == "" {
			return
		}
		k := primary.ServerPublicKeyHex
		if key != "" {
			var ok bool
			if k, ok = keyToHex(key); !ok {
				return
			}
		}
		out = append(out, Node{Endpoint: ep, ServerPublicKeyHex: k})
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case nil:
		case string:
			s := strings.TrimSpace(x)
			if strings.HasPrefix(s, "[{") || strings.HasPrefix(s, "[\"") {
				var list []any
				if json.Unmarshal([]byte(s), &list) == nil {
					walk(list)
				}
				return
			}
			for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
				add(f, "")
			}
		case []string:
			for _, s := range x {
				add(s, "")
			}
		case []any:
			for _, e := range x {
				switch y := e.(type) {
				case string:
					add(y, "")
				case map[string]any:
					add(firstString(y, "endpoint", "wg_endpoint"), firstString(y, "server_public_key", "public_key"))
				}
			}
		case map[string]any:
			add(firstString(x, "endpoint", "wg_endpoint"), firstString(x, "server_public_key", "public_key"))
		}
	}
	walk(raw)
	all := mergeNodes(primary, out)
	if len(all) <= 1 {
		return nil
	}
	return all
}

// mergeNodes is primary followed by every valid node of rest not already listed.
func mergeNodes(primary Node, rest []Node) []Node {
	out := make([]Node, 0, 1+len(rest))
	seen := map[Node]bool{}
	for _, n := range append([]Node{primary}, rest...) {
		if !n.valid() || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// keyToHex accepts a WireGuard public key as base64 (the wire form) or as hex.
func keyToHex(k string) (string, bool) {
	if len(k) == 64 {
		if _, err := hex.DecodeString(k); err == nil {
			return strings.ToLower(k), true
		}
	}
	h, err := keyBase64ToHex(k)
	return h, err == nil
}
