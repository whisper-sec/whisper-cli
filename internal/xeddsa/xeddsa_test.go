// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package xeddsa

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestSign_ChecksFromThePublicKeyAloneAndForNothingElse(t *testing.T) {
	for i := range 16 { // both signs of the Edwards form turn up
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, msg := [KeySize]byte(k.PublicKey().Bytes()), []byte("a message")
		sig, err := Sign([KeySize]byte(k.Bytes()), msg)
		if err != nil || !Verify(pub, msg, sig) {
			t.Fatalf("key %d: a good signature does not check: %v", i, err)
		}
		if Verify(pub, []byte("another"), sig) || Verify(pub, msg, sig[:63]) || Verify(pub, msg, nil) {
			t.Fatalf("key %d: it checks for something else", i)
		}
		for j := range sig {
			bad := append([]byte(nil), sig...)
			bad[j] ^= 1
			if Verify(pub, msg, bad) {
				t.Fatalf("key %d: byte %d of the signature does not count", i, j)
			}
		}
		pub[31] |= 0x80 // the same key to X25519, another string of bytes
		if Verify(pub, msg, sig) {
			t.Fatalf("key %d: a second spelling of the key checks", i)
		}
	}
}

// With R the identity and s zero, a verifier that takes a low-order key takes this for any message now and then.
func TestVerify_ALowOrderKeySignsNothing(t *testing.T) {
	forged := make([]byte, SignatureSize)
	forged[0] = 1
	minusOne := [KeySize]byte{0xec, 31: 0x7f}
	for i := 1; i < 31; i++ {
		minusOne[i] = 0xff
	}
	for _, pub := range [][KeySize]byte{{}, {1}, minusOne} {
		for i := range 64 {
			if Verify(pub, []byte{byte(i)}, forged) {
				t.Fatalf("anybody signs for %x", pub)
			}
		}
	}
}
