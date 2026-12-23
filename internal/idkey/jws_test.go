// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package idkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
)

func mustKey(t *testing.T) *Keypair {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

// verifyToken is an independent ES256 check (RFC 7515/7518), written from the spec rather than
// from the producer, so the two cannot share a mistake.
func verifyToken(t *testing.T, pub *ecdsa.PublicKey, token string) (hdr map[string]string, payload []byte) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[1] == "" {
		t.Fatalf("not an attached compact JWS: %q", token)
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("header base64url: %v", err)
	}
	if err := json.Unmarshal(hb, &hdr); err != nil {
		t.Fatalf("header JSON: %v", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature must be 64 raw bytes, got %d (%v)", len(sig), err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("signature does not verify under the signer's public key")
	}
	payload, err = base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("payload base64url: %v", err)
	}
	return hdr, payload
}

func TestSignCompactES256_RoundTripsWithTheKidOfTheSPKI(t *testing.T) {
	kp := mustKey(t)
	token, err := SignCompactES256(kp, []byte(`{"signer":"a.example","message":"hi"}`))
	if err != nil {
		t.Fatal(err)
	}
	hdr, payload := verifyToken(t, &kp.Private.PublicKey, token)
	if hdr["alg"] != "ES256" {
		t.Fatalf("alg = %q", hdr["alg"])
	}
	sum := sha256.Sum256(kp.SPKI())
	if hdr["kid"] != hex.EncodeToString(sum[:]) || hdr["kid"] != kp.PinDigest() || KID(kp) != kp.PinDigest() {
		t.Fatalf("kid %q must be the SHA-256 of the SPKI, which is also the DANE-EE pin %q", hdr["kid"], kp.PinDigest())
	}
	if string(payload) != `{"signer":"a.example","message":"hi"}` {
		t.Fatalf("payload = %q", payload)
	}
}

func TestSignCompactES256_RefusesEmptyAndOversizedPayloads(t *testing.T) {
	kp := mustKey(t)
	if _, err := SignCompactES256(kp, nil); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("an empty payload must be refused, got %v", err)
	}
	if _, err := SignCompactES256(kp, make([]byte, MaxJWSPayload+1)); err == nil {
		t.Fatal("a payload over the bound must be refused")
	}
	if _, err := SignCompactES256(nil, []byte("x")); err == nil {
		t.Fatal("a nil signer must be refused")
	}
}

// fakeSigner is a key store under test control: it can sign with the wrong key, return junk, fail,
// or claim a public half that is not P-256.
type fakeSigner struct {
	spki []byte
	sign func([]byte) ([]byte, error)
}

func (f fakeSigner) SPKI() []byte                         { return f.spki }
func (f fakeSigner) SignMessage(m []byte) ([]byte, error) { return f.sign(m) }
func (f fakeSigner) Store() string                        { return "test-store" }

func TestSignCompactES256_NeverEmitsATokenItsOwnKeyDoesNotVerify(t *testing.T) {
	mine, other := mustKey(t), mustKey(t)
	wrongKey := fakeSigner{spki: mine.SPKI(), sign: other.SignMessage}
	if _, err := SignCompactES256(wrongKey, []byte("x")); err == nil ||
		!strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("a store that signs with another key must not produce a token, got %v", err)
	}
	for name, der := range map[string][]byte{
		"not DER":     []byte("garbage"),
		"trailing":    append(mustDER(t, big.NewInt(1), big.NewInt(1)), 0),
		"zero r":      mustDER(t, big.NewInt(0), big.NewInt(1)),
		"negative s":  mustDER(t, big.NewInt(1), big.NewInt(-1)),
		"r too large": mustDER(t, new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1)),
	} {
		junk := fakeSigner{spki: mine.SPKI(), sign: func([]byte) ([]byte, error) { return der, nil }}
		if _, err := SignCompactES256(junk, []byte("x")); err == nil {
			t.Errorf("%s: a malformed signature must be refused", name)
		}
	}
	failing := fakeSigner{spki: mine.SPKI(), sign: func([]byte) ([]byte, error) { return nil, errors.New("user cancelled") }}
	if _, err := SignCompactES256(failing, []byte("x")); err == nil ||
		!strings.Contains(err.Error(), "test-store") || !strings.Contains(err.Error(), "user cancelled") {
		t.Fatalf("a store's failure must name the store and keep its reason, got %v", err)
	}
}

func TestSignCompactES256_RequiresAP256Key(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	for name, spki := range map[string][]byte{"P-384": der, "junk": []byte("nope"), "empty": nil} {
		s := fakeSigner{spki: spki, sign: func([]byte) ([]byte, error) { t.Fatal("must not sign"); return nil, nil }}
		if _, err := SignCompactES256(s, []byte("x")); err == nil {
			t.Errorf("%s: an ES256 token needs a P-256 key", name)
		}
	}
}

func mustDER(t *testing.T, r, s *big.Int) []byte {
	t.Helper()
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestJoseSignature_PadsShortIntegersToThirtyTwoBytes(t *testing.T) {
	raw, err := joseSignature(mustDER(t, big.NewInt(1), big.NewInt(258)))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 64 || raw[31] != 1 || raw[62] != 1 || raw[63] != 2 {
		t.Fatalf("R||S must be fixed-width and left-padded, got %x", raw)
	}
}

func TestSignMessageAs_BindsTheSignerAndShowsTheExactPayload(t *testing.T) {
	kp := mustKey(t)
	sm, err := SignMessageAs(kp, MessageClaims{Signer: "db-01.agents.example.", Address: "2A04:2A01:0:0::1",
		IssuedAt: 1700000000, Message: "a <b> & c"})
	if err != nil {
		t.Fatal(err)
	}
	_, payload := verifyToken(t, &kp.Private.PublicKey, sm.Token)
	if string(payload) != string(sm.Payload) {
		t.Fatalf("the shown payload %q must be the signed payload %q", sm.Payload, payload)
	}
	want := `{"signer":"db-01.agents.example","address":"2a04:2a01::1","kid":"` + kp.PinDigest() +
		`","iat":1700000000,"message":"a <b> & c"}`
	if string(payload) != want {
		t.Fatalf("payload\n got %s\nwant %s", payload, want)
	}
	if sm.Kid != kp.PinDigest() || sm.Store != StoreFile {
		t.Fatalf("kid/store = %s/%s", sm.Kid, sm.Store)
	}
}

func TestSignMessageAs_AnAddressAloneIsEnoughToNameTheSigner(t *testing.T) {
	sm, err := SignMessageAs(mustKey(t), MessageClaims{Address: "2a04:2a01::5", Message: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sm.Payload), `"signer"`) || !strings.Contains(string(sm.Payload), `"address":"2a04:2a01::5"`) {
		t.Fatalf("payload = %s", sm.Payload)
	}
}

func TestSignMessageAs_RefusesWhatTheVerifierWouldRefuse(t *testing.T) {
	kp := mustKey(t)
	cases := map[string]MessageClaims{
		"no signer claim": {Message: "x"},
		"blank claims":    {Signer: " . ", Address: "  ", Message: "x"},
		"v4 address":      {Address: "192.0.2.1", Message: "x"},
		"v4-mapped":       {Address: "::ffff:192.0.2.1", Message: "x"},
		"zoned address":   {Address: "fe80::1%en0", Message: "x"},
		"not an address":  {Address: "db-01", Message: "x"},
		"invalid UTF-8":   {Signer: "a.example", Message: "\xff\xfe"},
	}
	for name, c := range cases {
		if _, err := SignMessageAs(kp, c); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
	if _, err := SignMessageAs(nil, MessageClaims{Signer: "a.example"}); err == nil {
		t.Error("a nil signer must be refused")
	}
}

func TestKeypair_IsASignerHeldInAFile(t *testing.T) {
	var s Signer = mustKey(t)
	if s.Store() != StoreFile {
		t.Fatalf("store = %q", s.Store())
	}
	var empty *Keypair
	if _, err := empty.SignMessage([]byte("x")); err == nil {
		t.Fatal("a nil keypair must not sign")
	}
}
