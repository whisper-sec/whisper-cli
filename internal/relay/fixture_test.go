// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/relay"
)

// fixture_test.go holds the key material the relay's tests share: real identity keys, real tunnel keys and
// real signed bindings, so a pair list in a test is built and verified exactly as a relay site reads one.

// identity is a node's key-chain identity: its genesis digest and its head key.
type identity struct {
	digest relay.Digest
	key    *ecdsa.PrivateKey
}

func newIdentity(t testing.TB) identity {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var d relay.Digest
	if _, err := rand.Read(d[:]); err != nil {
		t.Fatal(err)
	}
	return identity{digest: d, key: k}
}

func (id identity) spki(t testing.TB) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&id.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// sign makes a whalenet signature under a label, as the CLI's identity key will.
func (id identity) sign(t testing.TB, label string, payload []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(relay.SignedBytes(label, payload))
	sig, err := ecdsa.SignASN1(rand.Reader, id.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func newX25519(t testing.TB) (priv, pub [relay.KeySize]byte) {
	t.Helper()
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatal(err)
	}
	priv[0] &= 248
	priv[31] = priv[31]&127 | 64
	p, err := relay.PublicKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return priv, p
}

// keys is one whale node's key material: its key-chain identity and its tunnel key pair.
type keys struct {
	id   identity
	priv [relay.KeySize]byte
	pub  [relay.KeySize]byte
}

func newKeys(t testing.TB) keys {
	t.Helper()
	k := keys{id: newIdentity(t)}
	k.priv, k.pub = newX25519(t)
	return k
}

// proof is the tunnel key's own word that this identity holds it.
func (k keys) proof(t testing.TB) []byte {
	t.Helper()
	p, err := relay.ProveHolder(k.priv, k.id.digest)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// side is the node's signed half of a pair-list row: its tunnel key, bound to its identity.
func (k keys) side(t testing.TB) json.RawMessage {
	t.Helper()
	sig := k.id.sign(t, relay.LabelTunnelBinding, relay.BindingPayload(k.id.digest, k.pub))
	return relay.MarshalSide(k.id.digest, [][]byte{k.id.spki(t)}, k.pub, sig, k.proof(t))
}

func must(t testing.TB, cond bool, format string, args ...any) {
	t.Helper()
	if !cond {
		t.Fatalf(format, args...)
	}
}

func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
