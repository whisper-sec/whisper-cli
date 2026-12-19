// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux

package enforce

import (
	"net/netip"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"github.com/whisper-sec/whisper-cli/internal/netstack"
	"github.com/whisper-sec/whisper-cli/internal/wgtun"
)

// userspaceDevice is a wireguard-go device over a gVisor netstack TUN: no interface, no root.
func userspaceDevice(t *testing.T) *device.Device {
	t.Helper()
	td, _, err := netstack.CreateNetTUN([]netip.Addr{tSelf}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(td, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	return dev
}

func failoverTunnel(t *testing.T) (*Tunnel, wgtun.Node, wgtun.Node) {
	t.Helper()
	kp, err := wgtun.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a := wgtun.Node{Endpoint: "[2001:db8::a]:51826", ServerPublicKeyHex: strings.Repeat("a1", 32)}
	b := wgtun.Node{Endpoint: "[2001:db8::b]:51826", ServerPublicKeyHex: strings.Repeat("b2", 32)}
	cfg := wgtun.Config{Address: tSelf, PrivateKeyHex: kp.PrivateKeyHex, Keepalive: 25,
		Endpoint: a.Endpoint, ServerPublicKeyHex: a.ServerPublicKeyHex, Nodes: []wgtun.Node{a, b}}
	dev := userspaceDevice(t)
	if err := dev.IpcSet(wgtun.UAPIConfig(cfg)); err != nil {
		t.Fatal(err)
	}
	tn := &Tunnel{dev: dev, cfg: cfg, logf: func(string, ...any) {}}
	tn.fo = tn.newFailover()
	return tn, a, b
}

func TestEnforcedFailoverDeviceMovesTheOnlyBoxPeer(t *testing.T) {
	tn, a, b := failoverTunnel(t)
	if !tn.fo.Enabled() || tn.fo.Active() != a {
		t.Fatalf("a two-node tunnel starts on its primary with the failover on: %v", tn.fo.Active())
	}
	d := failoverDevice{tn}
	if s, ok := d.Sample(a); !ok || !s.Handshake.IsZero() {
		t.Fatalf("sample of the installed peer: %+v %v", s, ok)
	}
	if err := d.Handshake(b); err != nil {
		t.Fatal(err)
	}
	dump, err := tn.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dump, a.ServerPublicKeyHex) {
		t.Fatal("the old node's peer must be gone: two box peers would both claim ::/0")
	}
	if !strings.Contains(dump, "public_key="+b.ServerPublicKeyHex) || !strings.Contains(dump, "endpoint="+b.Endpoint) {
		t.Fatalf("the survivor is the box peer now:\n%s", redactPrivate(dump))
	}
	if tn.cfg.Primary() != b || len(tn.cfg.Nodes) != 2 {
		t.Fatalf("the tunnel's configuration follows the move, so the dead path nudges the survivor: %+v", tn.cfg.Primary())
	}
	if s, ok := d.Sample(b); !ok || !s.Handshake.IsZero() || s.Rx != 0 {
		t.Fatalf("a peer installed afresh reads no handshake until one completes: %+v", s)
	}
}

func TestEnforcedSingleNodeTunnelHasNoFailover(t *testing.T) {
	tn, a, _ := failoverTunnel(t)
	tn.cfg.Nodes = nil
	tn.fo = tn.newFailover()
	if tn.fo.Enabled() || tn.fo.Active() != a {
		t.Fatal("one endpoint is today's tunnel exactly")
	}
}

// A check-in after a failover answers with the node the tunnel left as its primary. The tunnel
// stays where it is, because that node is still one of the answer's.
func TestCheckInAfterAFailoverStaysOnTheSurvivor(t *testing.T) {
	tn, a, b := failoverTunnel(t)
	if err := (failoverDevice{tn}).Handshake(b); err != nil {
		t.Fatal(err)
	}
	tn.renew = func() (wgtun.Config, error) {
		return wgtun.Config{Address: tSelf, Endpoint: a.Endpoint, ServerPublicKeyHex: a.ServerPublicKeyHex,
			Nodes: []wgtun.Node{a, b}}, nil
	}
	if err := tn.checkIn(); err != nil {
		t.Fatal(err)
	}
	if tn.cfg.Primary() != b || tn.fo.Active() != b {
		t.Fatalf("the check-in moved the tunnel back to the node it left: %v / %v", tn.cfg.Primary(), tn.fo.Active())
	}
	// An answer that no longer names the survivor is followed, as before.
	c := wgtun.Node{Endpoint: "[2001:db8::c]:51826", ServerPublicKeyHex: strings.Repeat("c3", 32)}
	tn.renew = func() (wgtun.Config, error) {
		return wgtun.Config{Address: tSelf, Endpoint: c.Endpoint, ServerPublicKeyHex: c.ServerPublicKeyHex}, nil
	}
	if err := tn.checkIn(); err != nil {
		t.Fatal(err)
	}
	if tn.cfg.Primary() != c || tn.fo.Enabled() {
		t.Fatalf("an answer without the active node is followed: %v", tn.cfg.Primary())
	}
}

func redactPrivate(dump string) string {
	var out []string
	for _, l := range strings.Split(dump, "\n") {
		if !strings.HasPrefix(l, "private_key=") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
