// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package rulepack

import (
	"crypto/ed25519"
	"crypto/x509"
	"strings"
)

// releaseKeys are the rule-pack signing keys this build pins, base64 of the raw 32 bytes or of
// the X.509 SPKI DER, one entry per key. They are the default trust source: the binary carries
// them and the release signature covers the binary, so no name server and no control plane can add
// one. To roll a key, ship a release with both, sign with the new one, then ship one without the old.
//
// The list is empty until a release key is published. An empty list trusts nothing, so a sensor
// with no key and no zone of its own keeps its shipped rules.
var releaseKeys = []string{}

// ReleaseKeys returns the keys pinned in this build.
func ReleaseKeys() []ed25519.PublicKey {
	keys, _ := ParseKeys(releaseKeys)
	return keys
}

// ParseKeys reads base64 Ed25519 public keys, raw 32 bytes or X.509 SPKI DER, in the standard or
// the URL-safe alphabet. Blank entries are ignored. An entry that is not such a key is never
// trusted; unreadable counts them, so a caller can say so.
func ParseKeys(in []string) (keys []ed25519.PublicKey, unreadable int) {
	for _, s := range in {
		if strings.TrimSpace(s) == "" {
			continue
		}
		k, ok := parseKey(s)
		if !ok {
			unreadable++
			continue
		}
		keys = append(keys, k)
	}
	return keys, unreadable
}

func parseKey(s string) (ed25519.PublicKey, bool) {
	b, err := decodeB64(s)
	if err != nil {
		return nil, false
	}
	if len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), true
	}
	k, err := x509.ParsePKIXPublicKey(b)
	if err != nil {
		return nil, false
	}
	e, ok := k.(ed25519.PublicKey)
	return e, ok
}
