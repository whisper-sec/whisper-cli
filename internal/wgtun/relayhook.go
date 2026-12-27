// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// Relays reaches a peer that has no direct path. It is set in a build that has the relay client; nil otherwise.
type Relays interface {
	// Wrap puts the exchange with the relays on the socket the device uses.
	Wrap(inner conn.Bind, privateKeyHex string) (conn.Bind, error)
	// Kick tells the relays again where this node is, after its socket changed.
	Kick(now time.Time)
}

// relayHook is the tunnel's work with the relays, in a build that has the client.
type relayHook interface {
	// run works until the tunnel stops.
	run(t *Tunnel)
	// promoted is told that the peer got a path at endpoint. Called with the tunnel's mu held.
	promoted(d *directPeer, endpoint string, now time.Time)
}

// relaySeat is what one peer does at the relays. A peer that never had to do with one has none.
type relaySeat interface {
	// carrier is the relay that carries the peer, "" for none.
	carrier() string
	// unstable names the relays this peer passes over for now.
	unstable(now time.Time) []string
}

// newRelayHook is nil in a build without the relay client, and then Tunnel.relays is nil too.
var newRelayHook func(r Relays) relayHook

func (d *directPeer) relayCarrier() string {
	if d.relay == nil {
		return ""
	}
	return d.relay.carrier()
}

func (d *directPeer) relaysUnstable(now time.Time) []string {
	if d.relay == nil {
		return nil
	}
	return d.relay.unstable(now)
}
