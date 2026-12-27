// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/trustverify"
)

// Version 2 of the .wenc container: the same layout as version 1, sealed with HPKE over the hybrid KEM MLKEM768-P256
// (0x0050) as draft-ietf-hpke-pq-05 defines it, with HKDF-SHA256 and AES-256-GCM. The recipient's P-256 half is the
// identity key version 1 uses; the ML-KEM-768 half is a second key. The message stays closed while one of the two holds.
//
// The draft is not an RFC yet. What version 2 means is fixed by the vectors in testdata/, not by a later draft: a
// different form gets a version byte of its own.

const (
	wencVersionHybrid = 2
	wencKEMHybrid     = 0x0050
	// wencHybridEnc is the length of an encapsulated key: the ML-KEM-768 ciphertext, then the ephemeral P-256 point.
	wencHybridEnc = mlkem.CiphertextSize768 + 65
	// kemSeedPEMType is the block an agent that holds its own key keeps behind the EC key in the same --key file.
	kemSeedPEMType = "WHISPER ML-KEM-768 SEED"
	// hybridEnv turns on the lookup of a recipient's hybrid key. It is off until the key records are published.
	hybridEnv = "WHISPER_ENCRYPT_HYBRID"
)

// hybridOn reports whether encrypt asks for a hybrid key without being told to by a flag.
func hybridOn() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(hybridEnv))) {
	case "1", "on", "true", "yes":
		return true
	}
	return false
}

func hybridInfo(recipient string) []byte { return []byte("whisper-encrypt:v2:" + recipient) }

// recipientHybridKey is the recipient's hybrid public key, or nil when DNSSEC proves that there is none. A lookup that
// fails is an error: falling back to version 1 then would let whoever breaks the lookup choose the weaker form.
func recipientHybridKey(fqdn, resolver string) (hpke.PublicKey, error) {
	res := trustverify.NewNetResolver(strings.TrimSpace(resolver))
	v := trustverify.NewValidator(res, trustverify.IANARootAnchors(), time.Now())
	cx, cancel := ctx()
	defer cancel()
	raw, err := v.ValidateKemKey(cx, fqdn)
	if err != nil || raw == nil {
		return nil, err
	}
	pinned, err := recipientPublicKey(fqdn, resolver)
	if err != nil {
		return nil, err
	}
	return hybridKeyFor(raw, pinned)
}

// hybridKeyFor reads a published hybrid key and refuses one whose P-256 half is not the recipient's identity key. Such a
// record was left behind when the identity took another key, and its holder could not open the file.
func hybridKeyFor(raw []byte, pinned kemPub) (hpke.PublicKey, error) {
	point, err := pinned.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if len(raw) < len(point) || !bytes.Equal(raw[len(raw)-len(point):], point) {
		return nil, errors.New("its published hybrid key does not belong to its identity key; the records may still be" +
			" changing, so try again in a few minutes")
	}
	return hpke.MLKEM768P256().NewPublicKey(raw)
}

// sealFor seals plaintext in the form the recipient can read: version 2 when a hybrid key is published, version 1 when
// DNSSEC proves there is none and required is false. The second value is the version it used.
func sealFor(recipient, resolver string, required bool, plaintext []byte) ([]byte, int, error) {
	if required || hybridOn() {
		pk, err := recipientHybridKey(recipient, resolver)
		if err != nil {
			return nil, 0, fmt.Errorf("hybrid key for %s: %w", recipient, err)
		}
		if pk != nil {
			blob, err := hybridSeal(recipient, pk, plaintext)
			if err != nil {
				return nil, 0, fmt.Errorf("encrypt: %w", err)
			}
			return blob, wencVersionHybrid, nil
		}
		if required {
			return nil, 0, fmt.Errorf("%s publishes no hybrid key; without --require-hybrid the file is encrypted"+
				" to its P-256 key", recipient)
		}
	}
	pkR, err := recipientPublicKey(recipient, resolver)
	if err != nil {
		return nil, 0, fmt.Errorf("recipient key for %s: %w", recipient, err)
	}
	blob, err := hpkeSeal(recipient, pkR, plaintext)
	if err != nil {
		return nil, 0, fmt.Errorf("encrypt: %w", err)
	}
	return blob, wencVersion, nil
}

func hybridSeal(recipient string, pk hpke.PublicKey, plaintext []byte) ([]byte, error) {
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), hybridInfo(recipient))
	if err != nil {
		return nil, err
	}
	header := marshalWenc(wencVersionHybrid, wencKEMHybrid, recipient, enc)
	ct, err := sender.Seal(header, plaintext)
	if err != nil {
		return nil, err
	}
	return append(header, ct...), nil
}

func hybridOpen(m *wencMsg, sk hpke.PrivateKey) ([]byte, error) {
	r, err := hpke.NewRecipient(m.enc, sk, hpke.HKDFSHA256(), hpke.AES256GCM(), hybridInfo(m.recipient))
	if err != nil {
		return nil, err
	}
	return r.Open(m.header, m.ct)
}

// hybridPrivateKey joins the agent's P-256 identity key and its ML-KEM-768 seed (64 octets, d then z).
func hybridPrivateKey(ecPEM, seed []byte) (hpke.PrivateKey, error) {
	key, err := parsePrivateKey(string(ecPEM))
	if err != nil {
		return nil, err
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok || ec.Curve.Params().BitSize != 256 {
		return nil, fmt.Errorf("identity key is not an EC P-256 key")
	}
	t, err := ec.ECDH()
	if err != nil {
		return nil, err
	}
	pq, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-768 seed: %w", err)
	}
	return hpke.NewHybridPrivateKey(pq, t)
}

// hybridDecryptionKey is decryptionKey for version 2: both halves from the --key file, or both from the control plane.
func hybridDecryptionKey(keyPath string) (hpke.PrivateKey, string, error) {
	if strings.TrimSpace(keyPath) != "" {
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, "", fmt.Errorf("read key %s: %w", keyPath, err)
		}
		seed := kemSeedFromPEM(raw)
		if seed == nil {
			return nil, "", fmt.Errorf("this message needs your ML-KEM key too, and %s has no %q block", keyPath,
				kemSeedPEMType)
		}
		sk, err := hybridPrivateKey(raw, seed)
		return sk, "", err
	}
	keyPEM, seed64, fqdn, err := fetchIdentityKey()
	if err != nil {
		return nil, "", err
	}
	if seed64 == "" {
		return nil, "", &client.ProblemError{
			Detail: "this message needs your ML-KEM key too, and the control plane did not return one"}
	}
	seed, err := base64.StdEncoding.DecodeString(seed64)
	if err != nil {
		return nil, "", fmt.Errorf("the control plane's ML-KEM seed is not base64")
	}
	sk, err := hybridPrivateKey([]byte(keyPEM), seed)
	return sk, fqdn, err
}

// kemSeedFromPEM is the seed block of a key file, or nil.
func kemSeedFromPEM(raw []byte) []byte {
	for {
		var blk *pem.Block
		if blk, raw = pem.Decode(raw); blk == nil {
			return nil
		}
		if blk.Type == kemSeedPEMType {
			return blk.Bytes
		}
	}
}
