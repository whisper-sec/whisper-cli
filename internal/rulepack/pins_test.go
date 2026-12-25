// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package rulepack

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"testing"
)

func TestParseKeysReadsEveryFormAndCountsWhatItRefuses(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	for _, good := range []string{
		base64.StdEncoding.EncodeToString(pub), base64.RawURLEncoding.EncodeToString(pub),
		base64.StdEncoding.EncodeToString(spki), " " + base64.RawStdEncoding.EncodeToString(spki) + "\n",
	} {
		keys, bad := ParseKeys([]string{good})
		if bad != 0 || len(keys) != 1 || !keys[0].Equal(pub) {
			t.Errorf("%q: %d keys, %d unreadable", good, len(keys), bad)
		}
	}

	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, junk := range []string{
		"k", "not a key", "%%%", base64.StdEncoding.EncodeToString(pub[:31]),
		base64.StdEncoding.EncodeToString(append(append([]byte{}, pub...), 0)), base64.StdEncoding.EncodeToString(other),
	} {
		if keys, bad := ParseKeys([]string{junk}); len(keys) != 0 || bad != 1 {
			t.Errorf("%q: %d keys, %d unreadable; want it refused", junk, len(keys), bad)
		}
	}
	if keys, bad := ParseKeys([]string{"", "  "}); len(keys) != 0 || bad != 0 {
		t.Errorf("blank entries: %d keys, %d unreadable; want them ignored", len(keys), bad)
	}
	if keys, bad := ParseKeys([]string{"junk", base64.StdEncoding.EncodeToString(pub)}); len(keys) != 1 || bad != 1 {
		t.Errorf("a bad entry beside a good one: %d keys, %d unreadable", len(keys), bad)
	}
}

// Every key a build pins must be readable and listed once: a typo would silently trust nothing.
func TestReleaseKeysAreAllReadableAndDistinct(t *testing.T) {
	keys, bad := ParseKeys(releaseKeys)
	if bad != 0 || len(keys) != len(releaseKeys) {
		t.Fatalf("%d of %d pinned release keys are readable", len(keys), len(releaseKeys))
	}
	if n := len(NewTrustedKeys(ReleaseKeys()...)); n != len(releaseKeys) {
		t.Fatalf("%d distinct keys in %d entries", n, len(releaseKeys))
	}
}
