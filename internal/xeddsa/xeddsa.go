// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Package xeddsa signs with an X25519 private key, the kind WireGuard uses, and checks such a signature from the
// public key alone. It is XEdDSA (the Signal specification): an X25519 key has an Edwards form, taken with sign bit
// zero, and the result checks as an ordinary Ed25519 signature against it.
package xeddsa

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"errors"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

// KeySize is the size of an X25519 key.
const KeySize = 32

// SignatureSize is the size of a signature.
const SignatureSize = ed25519.SignatureSize

// Sign signs message with an X25519 private key.
func Sign(private [KeySize]byte, message []byte) ([]byte, error) {
	a, err := edwards25519.NewScalar().SetBytesWithClamping(private[:])
	if err != nil {
		return nil, err
	}
	A := new(edwards25519.Point).ScalarBaseMult(a)
	if A.Bytes()[31]&0x80 != 0 { // a and -a are one X25519 key: which of the two it was tells nobody anything
		a.Negate(a)
		A.Negate(A)
	}
	var z [64]byte
	if _, err := rand.Read(z[:]); err != nil {
		return nil, errors.New("xeddsa: no randomness for a signature")
	}
	prefix := bytes.Repeat([]byte{0xff}, 32)
	prefix[0] = 0xfe
	r, err := hashToScalar(prefix, a.Bytes(), message, z[:])
	if err != nil {
		return nil, err
	}
	R := new(edwards25519.Point).ScalarBaseMult(r).Bytes()
	h, err := hashToScalar(R, A.Bytes(), message)
	if err != nil {
		return nil, err
	}
	s := edwards25519.NewScalar().MultiplyAdd(h, a, r)
	return append(R, s.Bytes()...), nil
}

// Verify reports whether signature is message signed with the private half of an X25519 public key. A low-order key,
// for which anybody can make a signature, and a second spelling of a good key verify nothing.
func Verify(public [KeySize]byte, message, signature []byte) bool {
	u, err := new(field.Element).SetBytes(public[:])
	if err != nil || !bytes.Equal(u.Bytes(), public[:]) || len(signature) != SignatureSize {
		return false
	}
	one := new(field.Element).One()
	y := new(field.Element).Subtract(u, one)
	y.Multiply(y, new(field.Element).Invert(new(field.Element).Add(u, one)))
	A, err := new(edwards25519.Point).SetBytes(y.Bytes())
	if err != nil || new(edwards25519.Point).MultByCofactor(A).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return false
	}
	return ed25519.Verify(y.Bytes(), message, signature)
}

func hashToScalar(parts ...[]byte) (*edwards25519.Scalar, error) {
	h := sha512.New()
	for _, p := range parts {
		h.Write(p)
	}
	return edwards25519.NewScalar().SetUniformBytes(h.Sum(nil))
}
