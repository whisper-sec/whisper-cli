// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package kel

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The COSE adopt proof vectors, generated and checked by the service: every verdict here
// must be the service's.
type coseVectors struct {
	SPKI        string `json:"spki"`
	OtherSPKI   string `json:"other_spki"`
	Statement   string `json:"statement"`
	NewKey      string `json:"new_key"`
	AdoptEvent  string `json:"adopt_event"`
	AdoptDigest string `json:"adopt_event_digest"`
	Cases       []struct {
		Name          string `json:"name"`
		Slot          string `json:"slot"`
		Form          string `json:"form"`
		Rule          string `json:"rule"`
		Verify        string `json:"verify"`
		StorableAdopt bool   `json:"storable_adopt"`
		StorableRot   bool   `json:"storable_rot"`
	} `json:"cases"`
}

func loadCoseVectors(t *testing.T) coseVectors {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "idkey", "testdata", "kel-cose-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v coseVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCOSEVectorsMatchTheService(t *testing.T) {
	v := loadCoseVectors(t)
	spki, st := b64(t, v.SPKI), b64(t, v.Statement)
	if len(v.Cases) < 20 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		slot := b64(t, c.Slot)
		if got := string(FormOf(slot)); got != c.Form {
			t.Errorf("%s: form %s, want %s", c.Name, got, c.Form)
		}
		if c.Form == "cose" {
			rule := "ok"
			if _, err := ParseCOSE(slot); err != nil {
				var ce *COSEError
				if !errors.As(err, &ce) {
					t.Fatalf("%s: %v is not a COSEError", c.Name, err)
				}
				rule = ce.Rule
			}
			if rule != c.Rule {
				t.Errorf("%s: rule %s, want %s", c.Name, rule, c.Rule)
			}
		}
		if got := VerifySignature(spki, st, slot); string(got) != c.Verify {
			t.Errorf("%s: verify %s, want %s", c.Name, got, c.Verify)
		}
		if got := storableProof(slot, ICP, Adopt, v.NewKey) == nil; got != c.StorableAdopt {
			t.Errorf("%s: storable on an adopt icp %v, want %v", c.Name, got, c.StorableAdopt)
		}
		if got := storableProof(slot, ROT, ByKey, v.NewKey) == nil; got != c.StorableRot {
			t.Errorf("%s: storable on a rot %v, want %v", c.Name, got, c.StorableRot)
		}
	}
}

func TestACOSEProvedAdoptEventParsesAndWalks(t *testing.T) {
	v := loadCoseVectors(t)
	ev, err := ParseEvent(b64(t, v.AdoptEvent))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Digest() != v.AdoptDigest {
		t.Fatalf("digest %s, want %s", ev.Digest(), v.AdoptDigest)
	}
	if FormOf(ev.Signature) != FormCOSE {
		t.Fatalf("the slot is %s", FormOf(ev.Signature))
	}
	st, err := ev.Statement()
	if err != nil {
		t.Fatal(err)
	}
	if string(st) != string(b64(t, v.Statement)) {
		t.Fatal("the statement is not the vectors' statement")
	}
	if got := VerifySignature(b64(t, v.SPKI), st, ev.Signature); got != SigValid {
		t.Fatalf("verify %s", got)
	}
	if got := VerifySignature(b64(t, v.OtherSPKI), st, ev.Signature); got != SigBad {
		t.Fatalf("another key verifies: %s", got)
	}
	if w := WalkChain([]Link{{Event: ev, SPKI: b64(t, v.SPKI)}}); !w.Valid {
		t.Fatalf("the chain of one COSE-proved adopt does not walk: %s", w.Reason)
	}
	// A rot to the committed key may carry the form too; it decodes, and the proof is then checked over the rot's own
	// statement, so this one, made for the adopt, does not verify.
	rot := *ev
	rot.Kind, rot.Authority, rot.Sequence, rot.Prior, rot.PriorCustody = ROT, ByKey, 1, ev.Digest(), ""
	got, err := ParseEvent(rot.Canonical())
	if err != nil {
		t.Fatalf("a rot carrying a COSE proof: %v", err)
	}
	rst, err := got.Statement()
	if err != nil {
		t.Fatal(err)
	}
	if c := VerifySignature(b64(t, v.SPKI), rst, got.Signature); c != SigBad {
		t.Fatalf("the adopt's proof verifies on a rot: %s", c)
	}
	// Any other move is refused when it is decoded.
	ric := rot
	ric.Kind = RIC
	if _, err := ParseEvent(ric.Canonical()); err == nil || !strings.Contains(err.Error(), "adopt icp or a rot") {
		t.Fatalf("a ric carrying a COSE proof: %v", err)
	}
}
