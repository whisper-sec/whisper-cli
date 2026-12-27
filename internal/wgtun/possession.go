// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"github.com/whisper-sec/whisper-cli/internal/xeddsa"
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
// It is an XEdDSA signature (internal/xeddsa).
func (k Keypair) ProvePossession(callerKey []byte, window int64) (string, error) {
	priv, err := hex.DecodeString(strings.TrimSpace(k.PrivateKeyHex))
	if err != nil || len(priv) != 32 || len(callerKey) != 32 {
		return "", errors.New("wgtun: a possession proof takes a 32-byte private key and caller key")
	}
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k.PublicKeyBase64))
	if err != nil || len(pub) != 32 {
		return "", errors.New("wgtun: the public key is not a WireGuard key")
	}
	msg := possessionMessage(pub, callerKey, window)
	sig, err := xeddsa.Sign([xeddsa.KeySize]byte(priv), msg)
	if err != nil {
		return "", err
	}
	if !xeddsa.Verify([xeddsa.KeySize]byte(pub), msg, sig) {
		return "", errors.New("wgtun: the public key is not this private key's")
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}
