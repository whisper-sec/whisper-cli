// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package idkey

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
)

// The node's renewal of its own Whalenet enrolment, signed with its identity key.

// The cross-language contract: the server's own test asserts the same digest for the
// same inputs, so a drift on either side fails one of the two.
func TestEnrolRenewalStatementMatchesTheServerByteForByte(t *testing.T) {
	s := EnrolRenewalStatement(netip.MustParseAddr("2a04:2a01:0:1::a1"), 1814313600000, 6047712)
	if len(s) != 64 {
		t.Fatalf("statement length = %d, want 64", len(s))
	}
	d := sha256.Sum256(s)
	const want = "e99cc1d338a40a2630aca813ce7346c8240c546d2c46a50bf1b91982dc62a084"
	if got := hex.EncodeToString(d[:]); got != want {
		t.Fatalf("statement digest = %s, want %s (the server derives the same bytes; one of us drifted)", got, want)
	}
	if !strings.HasPrefix(string(s), "whalenet-v1/enrol-renewal\x00") {
		t.Fatalf("the statement must carry its key-separation label: %q", string(s[:26]))
	}
}

func TestEnrolRenewalBindsAddressLapseAndWindow(t *testing.T) {
	a := netip.MustParseAddr("2a04:2a01:0:1::a1")
	base := EnrolRenewalStatement(a, 1000, 7)
	cases := map[string][]byte{
		"another address": EnrolRenewalStatement(netip.MustParseAddr("2a04:2a01:0:1::a2"), 1000, 7),
		"another lapse":   EnrolRenewalStatement(a, 1001, 7),
		"another window":  EnrolRenewalStatement(a, 1000, 8),
	}
	for name, other := range cases {
		if string(other) == string(base) {
			t.Errorf("%s must produce a different statement", name)
		}
	}
	// The renewal is its own object: never the enrolment challenge for the same facts.
	if string(EnrolmentChallenge(a, "", 7)) == string(base) {
		t.Error("a renewal must not be the connect challenge")
	}
}

func TestSignEnrolRenewalVerifiesWithThePublicKey(t *testing.T) {
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("2a04:2a01:0:1::a1")
	sig, err := kp.SignEnrolRenewal(a, 1814313600000, 6047712)
	if err != nil {
		t.Fatal(err)
	}
	der, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		t.Fatalf("signature is not base64: %v", err)
	}
	pubAny, err := x509.ParsePKIXPublicKey(mustB64(t, kp.MarshalSPKIBase64()))
	if err != nil {
		t.Fatal(err)
	}
	pub := pubAny.(*ecdsa.PublicKey)
	d := sha256.Sum256(EnrolRenewalStatement(a, 1814313600000, 6047712))
	if !ecdsa.VerifyASN1(pub, d[:], der) {
		t.Fatal("the renewal signature must verify over the statement")
	}
	other := sha256.Sum256(EnrolRenewalStatement(a, 1814313600001, 6047712))
	if ecdsa.VerifyASN1(pub, other[:], der) {
		t.Fatal("a signature for one lapse must not verify for another")
	}
}

func TestSignEnrolRenewalRefusesWhatItCannotBind(t *testing.T) {
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		k        *Keypair
		addr     netip.Addr
		notAfter int64
	}{
		"no key":           {nil, netip.MustParseAddr("2a04:2a01::1"), 5},
		"no address":       {kp, netip.Addr{}, 5},
		"an IPv4 address":  {kp, netip.MustParseAddr("192.0.2.1"), 5},
		"a mapped address": {kp, netip.MustParseAddr("::ffff:192.0.2.1"), 5},
		"a negative lapse": {kp, netip.MustParseAddr("2a04:2a01::1"), -1},
	}
	for name, c := range cases {
		if _, err := c.k.SignEnrolRenewal(c.addr, c.notAfter, 1); err == nil {
			t.Errorf("%s: signed something it cannot bind", name)
		}
	}
}

// A node with no expiry set signs over 0, which is how it takes one on.
func TestSignEnrolRenewalSignsOverZeroForANodeWithNoExpiry(t *testing.T) {
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if sig, err := kp.SignEnrolRenewal(netip.MustParseAddr("2a04:2a01::1"), 0, 1); err != nil || sig == "" {
		t.Fatalf("sig %q, err %v", sig, err)
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
