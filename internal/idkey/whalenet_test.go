// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package idkey

import (
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/relay"
)

// Key separation: the prefix whalenet-v1/ is reserved. The key-event signer refuses any bytes
// that begin with it, and the whalenet signer signs nothing else, so neither can be made to sign the
// other's objects.
func TestSignStatement_RefusesTheWhalenetPrefix(t *testing.T) {
	kp, err := Mint()
	if err != nil {
		t.Fatal(err)
	}
	if WhalenetPrefix != relay.ReservedPrefix {
		t.Fatalf("idkey reserves %q, the relay %q", WhalenetPrefix, relay.ReservedPrefix)
	}
	for _, s := range []string{"whalenet-v1/tunnel-binding\x00x", "whalenet-v1/", "whalenet-v1/row"} {
		if _, err := kp.SignStatement([]byte(s)); !errors.Is(err, ErrReservedPrefix) {
			t.Errorf("%q: want ErrReservedPrefix, got %v", s, err)
		}
	}
	// A control: an ordinary statement, and one that only contains the prefix later, still sign.
	for _, s := range []string{`{"seq":1}`, `{"note":"whalenet-v1/"}`} {
		if _, err := kp.SignStatement([]byte(s)); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func TestSignWhalenet_SignsOnlyWhalenetLabelsAndTheRelayVerifiesIt(t *testing.T) {
	kp, err := Mint()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "whalenet-v1/", "whisper-node-enrolment/v1", "whalenet-v2/x", "whalenet-v1/a\x00b"} {
		if _, err := kp.SignWhalenet(bad, nil); err == nil {
			t.Errorf("%q: signed", bad)
		}
	}
	var digest relay.Digest
	var tunnel [relay.KeySize]byte
	_, _ = rand.Read(digest[:])
	_, _ = rand.Read(tunnel[:])
	sig, err := kp.SignWhalenet(relay.LabelTunnelBinding, relay.BindingPayload(digest, tunnel))
	if err != nil {
		t.Fatal(err)
	}
	pub := &kp.Private.PublicKey
	if !relay.VerifyBinding([]*ecdsa.PublicKey{pub}, digest, tunnel, sig) {
		t.Fatal("the relay does not verify a binding the identity key made")
	}
	// The same payload under another label is not a binding.
	other, _ := kp.SignWhalenet("whalenet-v1/row", relay.BindingPayload(digest, tunnel))
	if relay.VerifyBinding([]*ecdsa.PublicKey{pub}, digest, tunnel, other) {
		t.Fatal("a row signature verified as a tunnel binding")
	}
}
