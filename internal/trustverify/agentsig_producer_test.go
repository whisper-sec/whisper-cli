// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package trustverify

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/idkey"
)

// The producer (idkey.SignMessageAs) and this verifier are written apart; these tests prove the
// two agree end to end, through the DNSSEC fixture, so a message signed as an agent is one
// `whisper verify --signature` accepts for that agent and refuses for any other.

// fixtureSigner is an idkey.Signer over a fixture agent's key, standing in for any key store.
type fixtureSigner struct{ ag *keyAgent }

func (f fixtureSigner) SPKI() []byte  { return f.ag.spki }
func (f fixtureSigner) Store() string { return "fixture" }
func (f fixtureSigner) SignMessage(m []byte) ([]byte, error) {
	sum := sha256.Sum256(m)
	return ecdsa.SignASN1(rand.Reader, f.ag.priv, sum[:])
}

func TestProducer_SignedMessageVerifiesForItsAgentOnly(t *testing.T) {
	fx := buildAKeyFixture(t)
	for name, claims := range map[string]idkey.MessageClaims{
		"by fqdn":    {Signer: fx.a.fqdn, Message: "release v1 is mine"},
		"by address": {Address: fx.a.addr.String(), Message: "release v1 is mine"},
		"by both":    {Signer: fx.a.fqdn, Address: fx.a.addr.String(), Message: "release v1 is mine"},
	} {
		sm, err := idkey.SignMessageAs(fixtureSigner{fx.a}, claims)
		if err != nil {
			t.Fatalf("%s: sign: %v", name, err)
		}
		if sm.Kid != fx.a.kid {
			t.Fatalf("%s: producer kid %s, verifier derives %s", name, sm.Kid, fx.a.kid)
		}
		for _, target := range []string{trimDot(fx.a.fqdn), fx.a.addr.String()} {
			rep := mustVerify(t, fx, sm.Token, target)
			if !rep.Verdict {
				t.Fatalf("%s via %s: must verify; checks: %+v", name, target, rep.Checks)
			}
			if string(rep.Payload) != string(sm.Payload) {
				t.Fatalf("%s: verified payload %q, shown payload %q", name, rep.Payload, sm.Payload)
			}
		}
		if rep := mustVerify(t, fx, sm.Token, trimDot(fx.b.fqdn)); rep.Verdict {
			t.Fatalf("%s: A's message MUST NOT verify as B", name)
		}
	}
}

func TestProducer_ClaimingAnotherAgentsNameFailsTheClaimsCheck(t *testing.T) {
	fx := buildAKeyFixture(t)
	// A signs a message that claims to be B. The key is A's, so as A the claim is a lie, and as
	// B the key is not B's: neither verifies.
	sm, err := idkey.SignMessageAs(fixtureSigner{fx.a}, idkey.MessageClaims{Signer: fx.b.fqdn, Message: "x"})
	if err != nil {
		t.Fatal(err)
	}
	repA := mustVerify(t, fx, sm.Token, trimDot(fx.a.fqdn))
	if repA.Verdict || checkOf(t, repA, "signed_claims").Status != StatusFail {
		t.Fatalf("a payload naming B, signed by A, must fail signed_claims as A; checks: %+v", repA.Checks)
	}
	if mustVerify(t, fx, sm.Token, trimDot(fx.b.fqdn)).Verdict {
		t.Fatal("A's key must not verify as B")
	}
}
