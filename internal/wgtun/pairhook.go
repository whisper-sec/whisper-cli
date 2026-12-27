// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// PairKeys gives the direct peers a pre-shared key. It is set in a build that has the exchange; nil otherwise.
type PairKeys interface {
	// Line is what status says about the peer's key; "" for nothing. The peer is its public key in hex.
	Line(peerKeyHex string, now time.Time) string
}

// pairHook is the device's bind in a build that has the exchange. It is told which peers the tunnel has and the
// key each one was given.
type pairHook interface {
	conn.Bind
	know(peerKeyHex string)
	forget(peerKeyHex string)
	slot(peerKeyHex, pskHex string)
	// run works until the tunnel stops.
	run(t *Tunnel)
}

// newPairHook wraps the device's bind. nil in a build without the exchange, and then Tunnel.tap is nil too.
var newPairHook func(inner conn.Bind, keys PairKeys) pairHook
