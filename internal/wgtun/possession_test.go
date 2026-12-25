// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

// checkPossession verifies as the service does: from the X25519 public key alone, mapped to its
// Edwards form with sign bit zero, by the standard library's Ed25519.
func checkPossession(t *testing.T, pubB64 string, caller []byte, window int64, proofB64 string) bool {
	t.Helper()
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := base64.StdEncoding.DecodeString(proofB64)
	if err != nil || len(proof) != 64 {
		t.Fatalf("proof is not 64 bytes of base64: %q", proofB64)
	}
	u, err := new(field.Element).SetBytes(pub)
	if err != nil {
		t.Fatal(err)
	}
	one := new(field.Element).One()
	den := new(field.Element).Add(u, one)
	y := new(field.Element).Subtract(u, one)
	y.Multiply(y, den.Invert(den))
	if _, err := new(edwards25519.Point).SetBytes(y.Bytes()); err != nil {
		t.Fatalf("the public key has no Edwards form: %v", err)
	}
	return ed25519.Verify(y.Bytes(), possessionMessage(pub, caller, window), proof)
}

func TestProvePossession_ChecksFromThePublicKeyAlone(t *testing.T) {
	caller := make([]byte, 32)
	caller[0] = 7
	// both signs of the Edwards form, fixed, then fresh keys. Throwaway test values.
	pairs := []Keypair{
		{PrivateKeyHex: "881439b039e5e442c18bcde5aa6a7296a0857df2c325caa27d45ec0c40fad276", PublicKeyBase64: "e3o0rqh2GOnPBePRllaGo+gOqEJj1+9zWErgViZwLBQ="},
		{PrivateKeyHex: "f02530bd65ed5cda29a17af39463960128e5c4aee9435971541ca37bc9e3d95b", PublicKeyBase64: "6Gy+XRGbdO6J18ybwePo7ed84wlf/cfxrkKOvNi7zSA="},
	}
	for i := 0; i < 16; i++ {
		kp, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		pairs = append(pairs, kp)
	}
	other := make([]byte, 32)
	for i, kp := range pairs {
		proof, err := kp.ProvePossession(caller, 5939000)
		if err != nil {
			t.Fatalf("pair %d: %v", i, err)
		}
		if !checkPossession(t, kp.PublicKeyBase64, caller, 5939000, proof) {
			t.Fatalf("pair %d: a good proof does not check", i)
		}
		if checkPossession(t, kp.PublicKeyBase64, other, 5939000, proof) {
			t.Fatalf("pair %d: the proof is good for another API key", i)
		}
		if checkPossession(t, kp.PublicKeyBase64, caller, 5939001, proof) {
			t.Fatalf("pair %d: the proof is good in another window", i)
		}
		if checkPossession(t, pairs[(i+1)%len(pairs)].PublicKeyBase64, caller, 5939000, proof) {
			t.Fatalf("pair %d: the proof is good for another public key", i)
		}
	}
}

func TestProvePossession_TheMessageIsTheOneTheServiceReads(t *testing.T) {
	pub, caller := make([]byte, 32), make([]byte, 32)
	pub[0], caller[0] = 1, 2
	want := hex.EncodeToString([]byte("whisper-wg-key-possession/v1")) + "00" +
		hex.EncodeToString(pub) + hex.EncodeToString(caller) + hex.EncodeToString([]byte("42"))
	if got := hex.EncodeToString(possessionMessage(pub, caller, 42)); got != want {
		t.Fatalf("message = %s, want %s", got, want)
	}
}

func TestProvePossession_RefusesAPairThatIsNotOne(t *testing.T) {
	kp, _ := GenerateKeypair()
	other, _ := GenerateKeypair()
	caller := make([]byte, 32)
	for name, bad := range map[string]Keypair{
		"another pair's public key": {PrivateKeyHex: kp.PrivateKeyHex, PublicKeyBase64: other.PublicKeyBase64},
		"no private key":            {PublicKeyBase64: kp.PublicKeyBase64},
		"a short private key":       {PrivateKeyHex: "abcd", PublicKeyBase64: kp.PublicKeyBase64},
	} {
		if proof, err := bad.ProvePossession(caller, 1); err == nil {
			t.Errorf("%s: got a proof %q", name, proof)
		}
	}
	if _, err := kp.ProvePossession(caller[:31], 1); err == nil {
		t.Error("a short caller key was signed")
	}
}
