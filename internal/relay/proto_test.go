// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net/netip"
	"testing"
)

func randKey(t *testing.T) (priv, pub [KeySize]byte) {
	t.Helper()
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatal(err)
	}
	p, err := PublicKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return priv, p
}

func TestControl_RoundTripsEveryKind(t *testing.T) {
	var cookie [CookieSize]byte
	copy(cookie[:], "cookie!!")
	cases := []any{
		NonceRequest{Cookie: cookie},
		NonceReply{Cookie: cookie, BootID: [8]byte{1, 2, 3}, Nonce: [16]byte{9}, Observed: netip.MustParseAddrPort("[2001:db8::1]:51820")},
		NonceReply{Cookie: cookie, Observed: netip.MustParseAddrPort("192.0.2.7:4444")},
		Hello{Cookie: cookie, TunnelKey: [32]byte{1}, RelayID: [32]byte{2}, Nonce: [16]byte{3}, MAC: [16]byte{4}},
		Answer{Code: AnswerUnknownRelayKey, Cookie: cookie, HelloMAC: [16]byte{5}, BootID: [8]byte{6}},
	}
	for _, c := range cases {
		var b []byte
		switch m := c.(type) {
		case NonceRequest:
			b = m.Marshal()
		case NonceReply:
			b = m.Marshal()
		case Hello:
			b = m.Marshal()
		case Answer:
			b = m.Marshal()
		}
		got, err := ParseControl(b)
		if err != nil {
			t.Fatalf("%T: %v", c, err)
		}
		if got != c {
			t.Fatalf("%T did not round-trip: %+v != %+v", c, got, c)
		}
	}
}

// No reply is larger than the message that causes it: the relay amplifies nothing.
func TestControl_NoReplyIsLargerThanItsRequest(t *testing.T) {
	if nonceReplySize > nonceRequestSize {
		t.Fatalf("nonce reply %d > request %d", nonceReplySize, nonceRequestSize)
	}
	if answerSize > helloSize {
		t.Fatalf("answer %d > hello %d", answerSize, helloSize)
	}
}

func TestControl_MalformedIsRefused(t *testing.T) {
	good := Hello{}.Marshal()
	cases := map[string][]byte{
		"empty":            nil,
		"short header":     {ctlMagic, ctlVersion},
		"wrong magic":      append([]byte{'X'}, good[1:]...),
		"wrong version":    append([]byte{ctlMagic, 2}, good[2:]...),
		"reserved set":     append([]byte{ctlMagic, ctlVersion, kindHello, 1}, good[4:]...),
		"unknown kind":     append([]byte{ctlMagic, ctlVersion, 9, 0}, good[4:]...),
		"hello truncated":  good[:len(good)-1],
		"hello extended":   append(append([]byte(nil), good...), 0),
		"request short":    NonceRequest{}.Marshal()[:40],
		"reply long":       append(NonceReply{Observed: netip.MustParseAddrPort("[::1]:1")}.Marshal(), 0),
		"answer bad code":  func() []byte { b := Answer{Code: 1}.Marshal(); b[4] = 7; return b }(),
		"answer code zero": func() []byte { b := Answer{Code: 1}.Marshal(); b[4] = 0; return b }(),
		"answer pad set":   func() []byte { b := Answer{Code: 1}.Marshal(); b[6] = 1; return b }(),
		"wireguard type 1": append([]byte{1, 0, 0, 0}, make([]byte, 144)...),
		"wireguard type 4": append([]byte{4, 0, 0, 0}, make([]byte, 28)...),
	}
	for name, b := range cases {
		if _, err := ParseControl(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: want ErrMalformed, got %v", name, err)
		}
	}
	if IsControl([]byte{1, 0, 0, 0}) || IsControl([]byte{4, 0, 0, 0, 1, 2}) {
		t.Fatal("a WireGuard message read as a relay control message")
	}
}

// Both ends derive the same k, and k is bound to both public keys: a different relay or tunnel key gives a
// different k.
func TestHelloKey_BothEndsAgreeAndItIsBoundToBothKeys(t *testing.T) {
	tPriv, tPub := randKey(t)
	rPriv, rPub := randKey(t)
	node, err := HelloKey(tPriv, rPub, tPub, rPub)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := HelloKey(rPriv, tPub, tPub, rPub)
	if err != nil {
		t.Fatal(err)
	}
	if node != rel {
		t.Fatal("the node and the relay derived different hello keys")
	}
	r2Priv, r2Pub := randKey(t)
	other, err := HelloKey(r2Priv, tPub, tPub, r2Pub)
	if err != nil || other == rel {
		t.Fatal("a second relay derived the same hello key")
	}
	// The info binds the keys: the same shared secret with the public keys swapped in the info differs.
	swapped, err := HelloKey(tPriv, rPub, rPub, tPub)
	if err != nil || swapped == node {
		t.Fatal("the HKDF info does not bind the public keys in order")
	}
}

// RFC 7748 section 6.1: an all-zero X25519 output is refused on both sides, so the relay never derives a
// key it could use.
func TestHelloKey_AllZeroOutputIsRefusedOnBothSides(t *testing.T) {
	priv, pub := randKey(t)
	var lowOrder [KeySize]byte // the identity point: X25519 with it is all zero for every scalar
	if _, err := HelloKey(priv, lowOrder, pub, lowOrder); !errors.Is(err, ErrLowOrder) {
		t.Fatalf("node side: want ErrLowOrder, got %v", err)
	}
	if _, err := HelloKey(priv, lowOrder, lowOrder, pub); !errors.Is(err, ErrLowOrder) {
		t.Fatalf("relay side: want ErrLowOrder, got %v", err)
	}
	// Another low-order point (order 8 on Curve25519) must be refused just the same.
	order8 := [KeySize]byte{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00}
	if _, err := HelloKey(priv, order8, pub, order8); !errors.Is(err, ErrLowOrder) {
		t.Fatalf("order-8 point: want ErrLowOrder, got %v", err)
	}
}

// The MAC binds the source: the same hello from another address or port does not verify.
func TestHelloMAC_BindsSourceNonceAndRelay(t *testing.T) {
	var k [KeySize]byte
	copy(k[:], bytes.Repeat([]byte{7}, KeySize))
	src := netip.MustParseAddrPort("[2001:db8::1]:51820")
	base := HelloMAC(k, [16]byte{1}, src, [32]byte{2})
	for name, got := range map[string][MACSize]byte{
		"port":  HelloMAC(k, [16]byte{1}, netip.MustParseAddrPort("[2001:db8::1]:51821"), [32]byte{2}),
		"addr":  HelloMAC(k, [16]byte{1}, netip.MustParseAddrPort("[2001:db8::2]:51820"), [32]byte{2}),
		"nonce": HelloMAC(k, [16]byte{9}, src, [32]byte{2}),
		"relay": HelloMAC(k, [16]byte{1}, src, [32]byte{3}),
	} {
		if got == base {
			t.Errorf("the MAC does not bind the %s", name)
		}
	}
	// A v4 source and its v4-mapped spelling are one source.
	v4 := netip.MustParseAddrPort("192.0.2.1:9")
	mapped := netip.AddrPortFrom(netip.AddrFrom16(v4.Addr().As16()), 9)
	if HelloMAC(k, [16]byte{}, v4, [32]byte{}) != HelloMAC(k, [16]byte{}, mapped, [32]byte{}) {
		t.Fatal("two spellings of one IPv4 source MAC differently")
	}
}

func TestWG_ParsesOnlyWellFormedHeaders(t *testing.T) {
	cases := []struct {
		name string
		b    []byte
		ok   bool
	}{
		{"initiation", append([]byte{1, 0, 0, 0}, make([]byte, 144)...), true},
		{"initiation short", append([]byte{1, 0, 0, 0}, make([]byte, 143)...), false},
		{"response", append([]byte{2, 0, 0, 0}, make([]byte, 88)...), true},
		{"response long", append([]byte{2, 0, 0, 0}, make([]byte, 89)...), false},
		{"cookie", append([]byte{3, 0, 0, 0}, make([]byte, 60)...), true},
		{"transport keepalive", append([]byte{4, 0, 0, 0}, make([]byte, 28)...), true},
		{"transport mtu-padded", append([]byte{4, 0, 0, 0}, make([]byte, 1416)...), true},
		{"transport short", append([]byte{4, 0, 0, 0}, make([]byte, 27)...), false},
		{"reserved set", append([]byte{1, 0, 1, 0}, make([]byte, 144)...), false},
		{"type 5", append([]byte{5, 0, 0, 0}, make([]byte, 60)...), false},
		{"empty", nil, false},
	}
	for _, c := range cases {
		if _, ok := parseWG(c.b); ok != c.ok {
			t.Errorf("%s: parse ok=%v, want %v", c.name, ok, c.ok)
		}
	}
}
