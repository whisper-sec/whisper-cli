// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"filippo.io/edwards25519"
)

// possessionDomain separates this signature from every other use of the key. Versioned.
const possessionDomain = "whisper-wg-key-possession/v1"

// possessionMessage is what both sides sign: the domain, a zero byte, the 32 public key bytes, the
// 32-byte digest of the API key the request presents, and the time window in decimal.
func possessionMessage(pub, callerKey []byte, window int64) []byte {
	m := append([]byte(possessionDomain), 0)
	m = append(m, pub...)
	m = append(m, callerKey...)
	return strconv.AppendInt(m, window, 10)
}

// ProvePossession signs, with the WireGuard private key itself, that whoever holds this API key
// (callerKey, kel.BirthCallerKey) holds this pair now. A WireGuard public key is no secret, so
// naming one proves nothing. The private key stays here; the service sees 64 bytes of base64.
//
// It is XEdDSA (the Signal specification): an X25519 key has an Edwards form, taken with sign bit
// zero, and the result checks as an ordinary Ed25519 signature against it.
func (k Keypair) ProvePossession(callerKey []byte, window int64) (string, error) {
	priv, err := hex.DecodeString(strings.TrimSpace(k.PrivateKeyHex))
	if err != nil || len(priv) != 32 || len(callerKey) != 32 {
		return "", errors.New("wgtun: a possession proof takes a 32-byte private key and caller key")
	}
	a, err := edwards25519.NewScalar().SetBytesWithClamping(priv)
	if err != nil {
		return "", errors.New("wgtun: the private key is not a WireGuard key")
	}
	A := new(edwards25519.Point).ScalarBaseMult(a)
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k.PublicKeyBase64))
	if err != nil || !bytes.Equal(pub, A.BytesMontgomery()) {
		return "", errors.New("wgtun: the public key is not this private key's")
	}
	if A.Bytes()[31]&0x80 != 0 { // a and -a are one X25519 key: which of the two it was tells nobody anything
		a.Negate(a)
		A.Negate(A)
	}
	msg := possessionMessage(pub, callerKey, window)
	var z [64]byte
	if _, err := rand.Read(z[:]); err != nil {
		return "", errors.New("wgtun: no randomness for a possession proof")
	}
	prefix := bytes.Repeat([]byte{0xff}, 32)
	prefix[0] = 0xfe
	r, err := hashToScalar(prefix, a.Bytes(), msg, z[:])
	if err != nil {
		return "", err
	}
	R := new(edwards25519.Point).ScalarBaseMult(r).Bytes()
	h, err := hashToScalar(R, A.Bytes(), msg)
	if err != nil {
		return "", err
	}
	s := edwards25519.NewScalar().MultiplyAdd(h, a, r)
	return base64.StdEncoding.EncodeToString(append(R, s.Bytes()...)), nil
}

func hashToScalar(parts ...[]byte) (*edwards25519.Scalar, error) {
	h := sha512.New()
	for _, p := range parts {
		h.Write(p)
	}
	return edwards25519.NewScalar().SetUniformBytes(h.Sum(nil))
}
