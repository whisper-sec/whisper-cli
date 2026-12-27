// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const hybridTo = "a1b2c3.agents.whisper.online"

// hybridAgent is an agent with both halves: its P-256 key in PEM, its ML-KEM seed and the joined private key.
func hybridAgent(t *testing.T) (ec *ecdsa.PrivateKey, ecPEM, seed []byte, sk hpke.PrivateKey) {
	t.Helper()
	ec, _ = testAgentKey(t)
	ecPEM = keyPEM(t, ec)
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	seed = dk.Bytes()
	if sk, err = hybridPrivateKey(ecPEM, seed); err != nil {
		t.Fatal(err)
	}
	return ec, ecPEM, seed, sk
}

func sealV2(t *testing.T, sk hpke.PrivateKey, text string) []byte {
	t.Helper()
	blob, err := hybridSeal(hybridTo, sk.PublicKey(), []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestHybridRoundTripAndTamper(t *testing.T) {
	_, _, _, sk := hybridAgent(t)
	blob := sealV2(t, sk, "for two locks")
	msg, err := parseWenc(blob)
	if err != nil {
		t.Fatal(err)
	}
	if msg.version != 2 || msg.recipient != hybridTo || len(msg.enc) != 1153 {
		t.Fatalf("version %d, recipient %q, enc %d octets", msg.version, msg.recipient, len(msg.enc))
	}
	if got, err := hybridOpen(msg, sk); err != nil || string(got) != "for two locks" {
		t.Fatalf("open: %q, %v", got, err)
	}
	// header: magic(4) version(1) kem(2) kdf(2) aead(2) rlen(2) recipient at 13; then elen(2), the ML-KEM ciphertext,
	// the P-256 point, the AEAD ciphertext.
	encAt := 13 + len(hybridTo) + 2
	for name, at := range map[string]int{"recipient": 13, "ML-KEM half": encAt + 5, "P-256 half": encAt + 1088 + 5,
		"ciphertext": len(blob) - 1} {
		bad := bytes.Clone(blob)
		bad[at] ^= 1
		m, err := parseWenc(bad)
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		if _, err := hybridOpen(m, sk); err == nil {
			t.Errorf("a changed %s still opened", name)
		}
	}
}

// Both halves are needed: one agent key with a foreign other half opens nothing.
func TestHybridNeedsBothHalves(t *testing.T) {
	_, ecPEM, seed, sk := hybridAgent(t)
	_, otherPEM, otherSeed, _ := hybridAgent(t)
	msg, err := parseWenc(sealV2(t, sk, "x"))
	if err != nil {
		t.Fatal(err)
	}
	for name, k := range map[string][2][]byte{"foreign ML-KEM key": {ecPEM, otherSeed}, "foreign P-256 key": {otherPEM, seed}} {
		wrong, err := hybridPrivateKey(k[0], k[1])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hybridOpen(msg, wrong); err == nil {
			t.Errorf("%s opened the message", name)
		}
	}
}

// A version 2 message relabelled as version 1, or the other way round, is refused before any key is used.
func TestVersionAndSuiteBelongTogether(t *testing.T) {
	ec, _, _, sk := hybridAgent(t)
	v2 := sealV2(t, sk, "x")
	pk, err := wencKEM.Scheme().UnmarshalBinaryPublicKey(ecPoint(t, ec))
	if err != nil {
		t.Fatal(err)
	}
	v1, err := hpkeSeal(hybridTo, pk, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if v1[4] != 1 || v2[4] != 2 {
		t.Fatalf("version octets %d and %d", v1[4], v2[4])
	}
	for name, blob := range map[string][]byte{"2 as 1": v2, "1 as 2": v1} {
		bad := bytes.Clone(blob)
		bad[4] = 3 - bad[4]
		if _, err := parseWenc(bad); err == nil || !strings.Contains(err.Error(), "ciphersuite") {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := bytes.Clone(v2)
	bad[4] = 3
	if _, err := parseWenc(bad); err == nil || !strings.Contains(err.Error(), "version") {
		t.Errorf("version 3: %v", err)
	}
	short := marshalWenc(2, wencKEMHybrid, hybridTo, make([]byte, 65))
	if _, err := parseWenc(short); err == nil || !strings.Contains(err.Error(), "1153") {
		t.Errorf("a short encapsulated key: %v", err)
	}
}

func ecPoint(t *testing.T, ec *ecdsa.PrivateKey) []byte {
	t.Helper()
	p, err := ec.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	return p.Bytes()
}

// A record whose P-256 half is not the recipient's identity key was left behind by a key change: refused, never sealed to.
func TestHybridKeyOfAnotherIdentityKeyIsRefused(t *testing.T) {
	ec, _, _, sk := hybridAgent(t)
	other, _ := testAgentKey(t)
	raw := sk.PublicKey().Bytes()
	pinned := func(k *ecdsa.PrivateKey) kemPub {
		p, err := wencKEM.Scheme().UnmarshalBinaryPublicKey(ecPoint(t, k))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := hybridKeyFor(raw, pinned(ec)); err != nil {
		t.Fatalf("its own key: %v", err)
	}
	for name, r := range map[string][]byte{"another P-256 half": raw, "cut": raw[:40], "empty": nil} {
		k := other
		if name != "another P-256 half" {
			k = ec
		}
		if pk, err := hybridKeyFor(r, pinned(k)); err == nil || pk != nil {
			t.Fatalf("%s: got a key", name)
		}
	}
}

// The key file of an agent that holds its own key: the EC block, then the seed block. The same file opens version 1.
func TestKeyFileWithBothBlocks(t *testing.T) {
	ec, ecPEM, seed, sk := hybridAgent(t)
	dir := t.TempDir()
	both, ecOnly := filepath.Join(dir, "both.pem"), filepath.Join(dir, "ec.pem")
	file := append(bytes.Clone(ecPEM), pem.EncodeToMemory(&pem.Block{Type: kemSeedPEMType, Bytes: seed})...)
	for path, raw := range map[string][]byte{both: file, ecOnly: ecPEM} {
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pk, err := wencKEM.Scheme().UnmarshalBinaryPublicKey(ecPoint(t, ec))
	if err != nil {
		t.Fatal(err)
	}
	v1, err := hpkeSeal(hybridTo, pk, []byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	for want, blob := range map[string][]byte{"one": v1, "two": sealV2(t, sk, "two")} {
		msg, err := parseWenc(blob)
		if err != nil {
			t.Fatal(err)
		}
		open, _, err := openerFor(msg, both)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := open(); err != nil || string(got) != want {
			t.Errorf("%s: %q, %v", want, got, err)
		}
	}
	msg, _ := parseWenc(sealV2(t, sk, "two"))
	if _, _, err := openerFor(msg, ecOnly); err == nil || !strings.Contains(err.Error(), kemSeedPEMType) {
		t.Errorf("a file without the seed: %v", err)
	}
}

func TestHybridIsOffUntilAsked(t *testing.T) {
	for v, want := range map[string]bool{"": false, "0": false, "off": false, "on": true, " 1 ": true, "TRUE": true} {
		t.Setenv(hybridEnv, v)
		if hybridOn() != want {
			t.Errorf("%s=%q: %v", hybridEnv, v, !want)
		}
	}
}

// The published vectors of the drafts version 2 rests on. When a Go release follows a draft that changed the KEM, this
// goes red, and version 2 files already written would no longer open: keep this form for version 2 and give the new one
// a version of its own.
func TestDraftVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/mlkem768-p256-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		HPKE struct {
			Info, PkRm, SkRm, Enc string
			Encryptions           []struct{ Pt, Aad, Ct string }
		} `json:"hpke_shake128_aes256gcm"`
		KEM []struct {
			Encapsulation string `json:"encapsulation_key"`
			PQ            string `json:"decapsulation_key_pq"`
			T             string `json:"decapsulation_key_t"`
		} `json:"kem"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	b := func(s string) []byte {
		out, err := hex.DecodeString(s)
		if err != nil || len(out) == 0 {
			t.Fatalf("vector %q: %v", s, err)
		}
		return out
	}
	sk, err := hpke.MLKEM768P256().NewPrivateKey(b(v.HPKE.SkRm))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sk.PublicKey().Bytes(), b(v.HPKE.PkRm)) {
		t.Fatal("the public key is not the draft's")
	}
	r, err := hpke.NewRecipient(b(v.HPKE.Enc), sk, hpke.SHAKE128(), hpke.AES256GCM(), b(v.HPKE.Info))
	if err != nil {
		t.Fatal(err)
	}
	if len(v.HPKE.Encryptions) == 0 || len(v.KEM) == 0 {
		t.Fatal("no vectors")
	}
	for i, e := range v.HPKE.Encryptions {
		if got, err := r.Open(b(e.Aad), b(e.Ct)); err != nil || !bytes.Equal(got, b(e.Pt)) {
			t.Fatalf("encryption %d: %x, %v", i, got, err)
		}
	}
	// two keys that were made apart and joined, as an agent's are, give the draft's public key
	for i, k := range v.KEM {
		pq, err := mlkem.NewDecapsulationKey768(b(k.PQ))
		if err != nil {
			t.Fatal(err)
		}
		ec, err := ecdh.P256().NewPrivateKey(b(k.T))
		if err != nil {
			t.Fatal(err)
		}
		joined, err := hpke.NewHybridPrivateKey(pq, ec)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(joined.PublicKey().Bytes(), b(k.Encapsulation)) {
			t.Errorf("KEM vector %d: another public key", i)
		}
	}
}
