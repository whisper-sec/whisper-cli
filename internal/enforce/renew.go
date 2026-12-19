// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

import (
	"errors"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/wgtun"
)

// ErrRenewRefused marks a renewal the control plane REFUSED and would refuse again (the agent
// revoked, the scope gone, the key not the one it pinned), as distinct from one that could not
// reach it or met a transient fault. The tunnel stops doubling its way up to the slowest pace and
// goes straight there, as the userspace holder does for the same refusal.
var ErrRenewRefused = errors.New("refused by the Whisper side")

// nextRenewBackoff is the wait before the next renewal after one that failed with err, and the
// backoff the one after that starts from. A refusal waits the longest at once; anything else
// keeps the doubling.
func nextRenewBackoff(cur, max time.Duration, err error) (wait, next time.Duration) {
	if errors.Is(err, ErrRenewRefused) {
		return max, max
	}
	next = cur * 2
	if next > max {
		next = max
	}
	return cur, next
}

// samePeer reports two configurations for the same box side: one endpoint and one server key.
func samePeer(a, b wgtun.Config) bool {
	return a.Endpoint == b.Endpoint && a.ServerPublicKeyHex == b.ServerPublicKeyHex
}

// keepActiveNode is a check-in's answer with the tunnel left on the node it is on, when that
// node is still one of the answer's. The answer names its primary first, and after a
// failover that is usually the node the tunnel just left because it went silent: following it
// back would undo the move. ok is false when the answer no longer names the active node, and
// the caller follows the answer's primary as before.
func keepActiveNode(cur, next wgtun.Config) (wgtun.Config, bool) {
	if !next.HasNode(cur.Primary()) {
		return next, false
	}
	return next.WithNode(cur.Primary()), true
}

// resolveNodes resolves every node of c to the literal ip:port the device needs, the primary
// first. A primary that does not resolve is an error, as it always was; an alternate that does
// not is left out, since the tunnel works without it.
func resolveNodes(c wgtun.Config, resolve func(string) (string, error)) ([]wgtun.Node, error) {
	var out []wgtun.Node
	for i, n := range c.AllNodes() {
		ep, err := resolve(n.Endpoint)
		if err != nil {
			if i == 0 {
				return nil, errors.New("could not resolve the WireGuard endpoint")
			}
			continue
		}
		out = append(out, wgtun.Node{Endpoint: ep, ServerPublicKeyHex: n.ServerPublicKeyHex})
	}
	if len(out) == 0 {
		return nil, errors.New("the control plane answered without a usable tunnel")
	}
	return out, nil
}

// renewedConfig merges what a re-registration answered into the running configuration. The
// /128 must not move: the namespace, the filter and the agent's sockets are all built on it,
// and an answer naming a different address is refused rather than followed. The private key
// is kept unless the control plane minted a new one, and every node's endpoint is resolved to
// the literal the device needs. Direct peers stay off.

func renewedConfig(cur, fresh wgtun.Config, resolve func(string) (string, error)) (wgtun.Config, error) {
	if fresh.Address != cur.Address {
		return wgtun.Config{}, errors.New("the control plane answered with a different address")
	}
	if fresh.ServerPublicKeyHex == "" || fresh.Endpoint == "" {
		return wgtun.Config{}, errors.New("the control plane answered without a usable tunnel")
	}
	if fresh.PrivateKeyHex == "" {
		fresh.PrivateKeyHex = cur.PrivateKeyHex
	}
	nodes, err := resolveNodes(fresh, resolve)
	if err != nil {
		return wgtun.Config{}, err
	}
	fresh.Endpoint = nodes[0].Endpoint
	fresh.Nodes = nodes
	fresh.Peers = nil
	if fresh.Keepalive <= 0 {
		fresh.Keepalive = cur.Keepalive
	}
	return fresh, nil
}
