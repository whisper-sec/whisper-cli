// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// refusingRelays must not be asked for anything.
type refusingRelays struct{ t *testing.T }

func (r refusingRelays) Wrap(conn.Bind, string) (conn.Bind, error) {
	r.t.Error("a build without the relay client wrapped its socket")
	return nil, errors.New("not here")
}

func (r refusingRelays) Kick(time.Time) {
	r.t.Error("a build without the relay client called on a relay")
}

// TestABuildWithoutTheRelayHookRunsATunnel: with no relay client a tunnel comes up, its socket is remade, and a peer's
// state says that no relay carries it.
func TestABuildWithoutTheRelayHookRunsATunnel(t *testing.T) {
	was := newRelayHook
	newRelayHook = nil
	t.Cleanup(func() { newRelayHook = was })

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
	tun, err := Start(cfg, Options{HealthInterval: time.Hour, Relays: refusingRelays{t}})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(tun.Stop)
	if tun.relays != nil {
		t.Fatalf("the tunnel works with relays through a %T", tun.relays)
	}
	if err := tun.rebindUDP(); err != nil {
		t.Fatalf("rebind: %v", err)
	}
	row := Peer{Address: netip.MustParseAddr("2001:db8:4::19"), PublicKeyHex: farHex, Endpoint: "[::1]:7", Path: "direct-public"}
	if err := tun.SetDirectPeers([]Peer{row}); err != nil {
		t.Fatalf("SetDirectPeers: %v", err)
	}
	tun.mu.Lock()
	d := tun.direct[farHex]
	d.promoted = true // as the reconcile does when a handshake has landed
	p := d.peer
	tun.mu.Unlock()
	if won, ok := tun.promoteChecked(p, d); !ok || won.Source == SourceRelay {
		t.Fatalf("promoted %v by %+v", ok, won)
	}
	st := tun.DirectPeers()
	if len(st) != 1 || st[0].Relay != "" || len(st[0].RelayUnstable) != 0 || st[0].Path != "direct-public" {
		t.Fatalf("status: %+v", st)
	}
}
