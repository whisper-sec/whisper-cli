// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The pre-shared key slot: one PSK per peer, written by every document
// that creates a peer entry, changed in place at an epoch boundary, never cleared, strictly parsed.

const (
	pskA = "1111111111111111111111111111111111111111111111111111111111111111"
	pskB = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"
)

func TestNormalisePSK_AcceptsHexOnlyAndRefusesTheRest(t *testing.T) {
	if got, err := normalisePSK(strings.ToUpper(pskB)); err != nil || got != pskB {
		t.Fatalf("upper-case hex = %q, %v; want the lower-case form", got, err)
	}
	for name, in := range map[string]string{
		"empty":             "",
		"short":             pskA[:62],
		"long":              pskA + "11",
		"non-hex":           strings.Repeat("zz", 32),
		"newline inject":    pskA[:63] + "\n",
		"directive smuggle": pskA[:40] + "\nremove=true\n" + pskA[:10],
		"base64 form":       "ERERERERERERERERERERERERERERERERERERERERERE=",
	} {
		if _, err := normalisePSK(in); err == nil {
			t.Errorf("%s: accepted %q", name, in)
		}
	}
	if _, err := normalisePSK(strings.Repeat("0", 64)); err != errZeroPSK {
		t.Fatalf("the all-zero key must be refused as no key, got %v", err)
	}
}

func TestUapiConfig_WritesTheBoxAndPeerPSK(t *testing.T) {
	cfg := Config{
		PrivateKeyHex:         strings.Repeat("a8", 32),
		ServerPublicKeyHex:    strings.Repeat("b1", 32),
		ServerPresharedKeyHex: strings.ToUpper(pskA),
		Endpoint:              "[::1]:51820",
		Address:               netip.MustParseAddr("2a04:2a01::10"),
		Peers: []Peer{
			{Address: netip.MustParseAddr("2a04:2a01::11"), PublicKeyHex: strings.Repeat("c2", 32), Endpoint: "[::1]:1", PresharedKeyHex: pskB},
			{Address: netip.MustParseAddr("2a04:2a01::12"), PublicKeyHex: strings.Repeat("d3", 32), Endpoint: "[::1]:2"},
		},
	}
	doc := uapiConfig(cfg)
	box := "public_key=" + cfg.ServerPublicKeyHex + "\npreshared_key=" + pskA + "\n"
	if !strings.Contains(doc, box) {
		t.Fatalf("the box peer does not carry its PSK right after its key:\n%s", redactPSK(doc))
	}
	peer := "public_key=" + strings.Repeat("c2", 32) + "\npreshared_key=" + pskB + "\n"
	if !strings.Contains(doc, peer) {
		t.Fatalf("the direct peer does not carry its PSK:\n%s", redactPSK(doc))
	}
	if strings.Count(doc, "preshared_key=") != 2 {
		t.Fatalf("a peer with no PSK got one:\n%s", redactPSK(doc))
	}
}

func TestUapiConfig_NeverWritesAMalformedPSK(t *testing.T) {
	cfg := Config{
		PrivateKeyHex:         strings.Repeat("a8", 32),
		ServerPublicKeyHex:    strings.Repeat("b1", 32),
		ServerPresharedKeyHex: "nothex\nremove=true",
		Endpoint:              "[::1]:51820",
		Address:               netip.MustParseAddr("2a04:2a01::10"),
		Peers: []Peer{
			{Address: netip.MustParseAddr("2a04:2a01::11"), PublicKeyHex: strings.Repeat("c2", 32), Endpoint: "[::1]:1", PresharedKeyHex: "zz\nremove=true"},
		},
	}
	doc := uapiConfig(cfg)
	if strings.Contains(doc, "preshared_key=") || strings.Contains(doc, "remove=true") {
		t.Fatalf("a malformed key reached the document:\n%s", doc)
	}
	if strings.Contains(doc, strings.Repeat("c2", 32)) {
		t.Fatal("a row with a malformed key was written without it (a downgrade)")
	}
	if err := cfg.validate(); err == nil {
		t.Fatal("Start must refuse a malformed box PSK")
	}
	if got := bringUpPeers(cfg); len(got) != 0 {
		t.Fatalf("bring-up kept a row with a malformed key: %+v", got)
	}
}

func TestQuietDoc_WritesThePeerBackWithItsPSK(t *testing.T) {
	p := Peer{PublicKeyHex: strings.Repeat("c2", 32)}
	doc := quietDoc(p, "[::1]:9", pskB)
	want := "remove=true\npublic_key=" + p.PublicKeyHex + "\npreshared_key=" + pskB + "\n"
	if !strings.Contains(doc, want) {
		t.Fatalf("the quiet write drops the PSK with the remove:\n%s", redactPSK(doc))
	}
	if strings.Contains(quietDoc(p, "[::1]:9", ""), "preshared_key") {
		t.Fatal("a peer with no PSK was given one")
	}
}

func TestPskUpdateDoc_IsUpdateOnly(t *testing.T) {
	doc := pskUpdateDoc(strings.Repeat("c2", 32), pskA)
	if doc != "public_key="+strings.Repeat("c2", 32)+"\nupdate_only=true\npreshared_key="+pskA+"\n" {
		t.Fatalf("unexpected rotation document: %q", redactPSK(doc))
	}
}

func TestParsePSKDump_ReportsPresenceOnly(t *testing.T) {
	dump := "private_key=" + strings.Repeat("a8", 32) + "\n" +
		"public_key=" + strings.Repeat("b1", 32) + "\npreshared_key=" + pskA + "\n" +
		"public_key=" + strings.Repeat("c2", 32) + "\npreshared_key=" + strings.Repeat("0", 64) + "\n" +
		"public_key=" + strings.Repeat("d3", 32) + "\n"
	got := parsePSKDump(dump)
	if !got[strings.Repeat("b1", 32)] || got[strings.Repeat("c2", 32)] || got[strings.Repeat("d3", 32)] {
		t.Fatalf("presence = %v", got)
	}
	if len(got) != 3 {
		t.Fatalf("want every peer listed, got %v", got)
	}
}

func redactPSK(doc string) string {
	return strings.NewReplacer(pskA, "<psk-a>", pskB, "<psk-b>").Replace(doc)
}

// pskPair is a client tunnel and its box with the PSKs each end was given.
func startPSKPair(t *testing.T, boxPSK, clientPSK string, dialTO time.Duration) (*Tunnel, *serverSide, string) {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	clientPubHex, err := keyBase64ToHex(kp.PublicKeyBase64)
	if err != nil {
		t.Fatal(err)
	}
	clientIP := mustAddr(t, "2001:db8:4::17")
	srv := startServerSide(t, clientPubHex, clientIP, 7001)
	if boxPSK != "" {
		if err := srv.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\npreshared_key=%s\n", clientPubHex, boxPSK)); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := FromWgQuick(srv.pubB64, net.JoinHostPort("::1", strconv.Itoa(srv.udpPort)), clientIP.String(),
		srv.serverIP.String(), "", "", kp.PrivateKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Keepalive = 1
	cfg.ServerPresharedKeyHex = clientPSK
	tun, err := Start(cfg, Options{DialTimeout: dialTO, HealthInterval: 200 * time.Millisecond})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(tun.Stop)
	return tun, srv, clientPubHex
}

// echoOnce dials the box's echo server through the tunnel within d and reports whether the bytes came back.
func echoOnce(tun *Tunnel, srv *serverSide, d time.Duration) bool {
	target := net.JoinHostPort(srv.serverIP.String(), "7001")
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		c, err := socks5Dial(tun.Addr(), target)
		if err != nil {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		_ = c.SetDeadline(time.Now().Add(d))
		_, werr := c.Write([]byte("psk"))
		buf := make([]byte, 3)
		_, rerr := io.ReadFull(c, buf)
		c.Close()
		if werr == nil && rerr == nil && string(buf) == "psk" {
			return true
		}
	}
	return false
}

// TestTunnel_PSKOnBothEndsCarries: a real handshake with the same PSK on both ends carries data, and the
// device reports the box peer as holding a PSK (what `wg show <iface> preshared-keys` lists).
func TestTunnel_PSKOnBothEndsCarries(t *testing.T) {
	if testing.Short() {
		t.Skip("real handshake")
	}
	tun, srv, _ := startPSKPair(t, pskA, pskA, liveness)
	if !echoOnce(tun, srv, liveness) {
		t.Fatal("no data through a tunnel whose ends hold the same PSK")
	}
	held, err := tun.PresharedKeyPeers()
	if err != nil || !held[tun.cfg.ServerPublicKeyHex] {
		t.Fatalf("the device does not report the box peer's PSK: %v %v", held, err)
	}
}

// TestTunnel_PSKMismatchCarriesNothing is the negative: a PSK the box does not hold fails the handshake,
// which is why the slot is only ever filled from a completed exchange.
func TestTunnel_PSKMismatchCarriesNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("real handshake")
	}
	tun, srv, _ := startPSKPair(t, pskA, pskB, time.Second)
	if echoOnce(tun, srv, 4*time.Second) {
		t.Fatal("data flowed although the two ends hold different PSKs")
	}
}

// TestTunnel_SetPresharedKeyRotatesInPlace: an epoch-boundary write on both ends changes the key the device
// holds, keeps the running session, and a fresh handshake under the new key carries data.
func TestTunnel_SetPresharedKeyRotatesInPlace(t *testing.T) {
	if testing.Short() {
		t.Skip("real handshake")
	}
	tun, srv, clientPubHex := startPSKPair(t, pskA, pskA, liveness)
	if !echoOnce(tun, srv, liveness) {
		t.Fatal("no data before the rotation")
	}
	if err := srv.dev.IpcSet(pskUpdateDoc(clientPubHex, pskB)); err != nil {
		t.Fatal(err)
	}
	if err := tun.SetPresharedKey(tun.cfg.ServerPublicKeyHex, pskB); err != nil {
		t.Fatalf("SetPresharedKey: %v", err)
	}
	if got := tun.pskFor(tun.cfg.ServerPublicKeyHex); got != pskB {
		t.Fatal("the tunnel does not remember the rotated key")
	}
	if !echoOnce(tun, srv, liveness) {
		t.Fatal("the running session stopped carrying at the rotation")
	}
	// Force a fresh handshake: the box drops its session by re-adding the client, so only the new key
	// can bring the pair back.
	dump, _ := srv.dev.IpcGet()
	if !strings.Contains(dump, "preshared_key="+pskB) {
		t.Fatal("the box does not hold the rotated key")
	}
	if err := srv.dev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\npublic_key=%s\npreshared_key=%s\nallowed_ip=2001:db8:4::17/128\n",
		clientPubHex, clientPubHex, pskB)); err != nil {
		t.Fatal(err)
	}
	_ = tun.setPeerEndpoint()
	if !echoOnce(tun, srv, liveness) {
		t.Fatal("a fresh handshake under the rotated key carried nothing")
	}
}

// A key write the device refuses is reported and not remembered as held, so the same call writes again.
func TestSetPresharedKey_AFailedWriteIsMadeAgain(t *testing.T) {
	tun := startPSKPairNoNet(t)
	box := tun.cfg.ServerPublicKeyHex
	if err := tun.SetPresharedKey(box, pskA); err != nil {
		t.Fatal(err)
	}
	tun.pskSet = func(string) error { return errors.New("refused: preshared_key=" + pskB) }
	err := tun.SetPresharedKey(box, pskB)
	if err == nil {
		t.Fatal("a failed key write was reported as done")
	}
	if strings.Contains(err.Error(), pskB) {
		t.Fatal("the error carries the key")
	}
	if tun.pskFor(box) != pskA {
		t.Fatal("the tunnel remembers a key the device did not take")
	}
	tun.pskSet = nil
	if err := tun.SetPresharedKey(box, pskB); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mustDump(t, tun), "preshared_key="+pskB) {
		t.Fatal("the second call did not write the key")
	}
}

// The same for a direct peer whose row brings a new key: the refresh reports the failed write, and the next
// refresh with the same row makes it again. A peer armed in the same refresh takes its key with the arm.
func TestSetDirectPeers_AFailedKeyWriteIsMadeAgain(t *testing.T) {
	tun := startPSKPairNoNet(t)
	far, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	farHex, _ := keyBase64ToHex(far.PublicKeyBase64)
	row := Peer{Address: netip.MustParseAddr("2001:db8:4::19"), PublicKeyHex: farHex, Endpoint: "[::1]:7", PresharedKeyHex: pskA}
	refuse := func(string) error { return errors.New("refused") }
	tun.pskSet = refuse
	if err := tun.SetDirectPeers([]Peer{row}); err != nil {
		t.Fatalf("a fresh peer takes its key with the arm: %v", err)
	}
	if !strings.Contains(mustDump(t, tun), "preshared_key="+pskA) {
		t.Fatal("the fresh peer was armed without its key")
	}
	row.PresharedKeyHex = pskB
	if err := tun.SetDirectPeers([]Peer{row}); err == nil {
		t.Fatal("a failed key write was swallowed")
	}
	if tun.pskFor(farHex) != pskA {
		t.Fatal("the tunnel remembers a key the device did not take")
	}
	tun.pskSet = nil
	if err := tun.SetDirectPeers([]Peer{row}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mustDump(t, tun), "preshared_key="+pskB) {
		t.Fatal("the next refresh did not write the key again")
	}
}

func TestSetPresharedKey_RefusesBadInput(t *testing.T) {
	tun := startPSKPairNoNet(t)
	box := tun.cfg.ServerPublicKeyHex
	for name, c := range map[string][2]string{
		"empty key":      {box, ""},
		"zero key":       {box, strings.Repeat("0", 64)},
		"malformed key":  {box, "zz"},
		"injection":      {box, pskA[:60] + "\nre"},
		"bad peer":       {"not-a-key", pskA},
		"peer injection": {box[:63] + "\n", pskA},
	} {
		if err := tun.SetPresharedKey(c[0], c[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if tun.pskFor(box) != "" {
		t.Fatal("a refused write was remembered")
	}
	var nilTun *Tunnel
	if err := nilTun.SetPresharedKey(box, pskA); err == nil {
		t.Fatal("a nil tunnel accepted a key")
	}
}

// startPSKPairNoNet is a started tunnel whose box is never reached: enough for the input checks.
func startPSKPairNoNet(t *testing.T) *Tunnel {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := FromWgQuick(srv.PublicKeyBase64, "[::1]:9", "2001:db8:4::18", "", "", "", kp.PrivateKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	tun, err := Start(cfg, Options{HealthInterval: time.Hour})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(tun.Stop)
	return tun
}

// TestSetDirectPeers_CarriesThePairPSK: a direct peer is armed with the key its row brings, a new key on a
// later read is written in place, a row with a malformed key is refused rather than armed without one,
// and a removed peer takes its key with it.
func TestSetDirectPeers_CarriesThePairPSK(t *testing.T) {
	tun := startPSKPairNoNet(t)
	far, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	farHex, _ := keyBase64ToHex(far.PublicKeyBase64)
	row := Peer{Address: netip.MustParseAddr("2001:db8:4::19"), PublicKeyHex: farHex, Endpoint: "[::1]:7", PresharedKeyHex: pskA}
	if err := tun.SetDirectPeers([]Peer{row}); err != nil {
		t.Fatalf("SetDirectPeers: %v", err)
	}
	if held, _ := tun.PresharedKeyPeers(); !held[farHex] {
		t.Fatalf("the direct peer was armed without its PSK: %v", held)
	}
	row.PresharedKeyHex = pskB
	if err := tun.SetDirectPeers([]Peer{row}); err != nil {
		t.Fatal(err)
	}
	if dump, _ := tun.dev.IpcGet(); !strings.Contains(dump, "preshared_key="+pskB) {
		t.Fatal("a new pair key on the row did not reach the device")
	}
	if err := tun.SetDirectPeers(nil); err != nil {
		t.Fatal(err)
	}
	if tun.pskFor(farHex) != "" {
		t.Fatal("a removed peer's key was kept")
	}
	row.PresharedKeyHex = "zz"
	_ = tun.SetDirectPeers([]Peer{row})
	if _, on := parsePSKDump(mustDump(t, tun))[farHex]; on {
		t.Fatal("a row with a malformed PSK was armed")
	}
}

func mustDump(t *testing.T, tun *Tunnel) string {
	t.Helper()
	d, err := tun.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestExpiredLeaseForgetsThePairPSK: a direct peer removed because its lease ran out takes its key with it,
// like every other removal. A row for the same peer that comes back with no key is armed without one, never
// with the key held before the lease ended.
func TestExpiredLeaseForgetsThePairPSK(t *testing.T) {
	tun := startPSKPairNoNet(t)
	far, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	farHex, _ := keyBase64ToHex(far.PublicKeyBase64)
	lapse := time.Now().Add(time.Hour)
	row := Peer{Address: netip.MustParseAddr("2001:db8:4::19"), PublicKeyHex: farHex, Endpoint: "[::1]:7",
		PresharedKeyHex: pskA, NotAfter: lapse}
	if err := tun.SetDirectPeers([]Peer{row}); err != nil {
		t.Fatalf("SetDirectPeers: %v", err)
	}
	if held, _ := tun.PresharedKeyPeers(); !held[farHex] {
		t.Fatalf("setup: the direct peer was armed without its PSK: %v", held)
	}
	tun.expireLeases(lapse.Add(time.Minute))
	if _, on := parsePSKDump(mustDump(t, tun))[farHex]; on {
		t.Fatal("setup: the lease ran out and the peer is still on the device")
	}
	if tun.pskFor(farHex) != "" {
		t.Fatal("the peer whose lease ran out left its key behind")
	}
	row.PresharedKeyHex, row.NotAfter = "", time.Time{}
	if err := tun.SetDirectPeers([]Peer{row}); err != nil {
		t.Fatal(err)
	}
	if held, _ := tun.PresharedKeyPeers(); held[farHex] {
		t.Fatal("a row with no key was armed with the key held before the lease ran out")
	}
}
