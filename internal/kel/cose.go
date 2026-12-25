// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package kel

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"unicode/utf8"
)

// The COSE_Sign1 possession proof of an adopt inception: an issuer that signs evidence in the
// browse COSE form proves the key it adopts by signing SHA-256 of the statement, under label 259
// "application/vnd.whisper-browse.key-event", instead of a DER signature over the statement itself.
// The rules are the service's own, pinned by the shared vectors in
// ../idkey/testdata/kel-cose-vectors.json.

// KeyEventContentType is the payload preimage content type (label 259) of a key-event proof.
const KeyEventContentType = "application/vnd.whisper-browse.key-event"

// MaxCOSE bounds a COSE proof; a stored event's proof slot holds at most this many bytes.
const MaxCOSE = 600

// ProofForm is what a proof slot holds, by its first byte.
type ProofForm string

// The proof forms.
const (
	FormNone      ProofForm = "none"
	FormDER       ProofForm = "der"
	FormCOSE      ProofForm = "cose"
	FormMalformed ProofForm = "malformed"
)

// FormOf reads the form of a proof slot: empty is unsigned, 0x30 DER, 0xd2 COSE_Sign1.
func FormOf(slot []byte) ProofForm {
	switch {
	case len(slot) == 0:
		return FormNone
	case slot[0] == 0x30:
		return FormDER
	case slot[0] == 0xd2:
		return FormCOSE
	}
	return FormMalformed
}

// COSEProof is a parsed key-event COSE proof.
type COSEProof struct {
	Protected []byte
	Alg       int
	Kid       []byte
	Iss       string
	Payload   []byte
	Signature []byte
	highS     bool
}

// COSEError names the rule a COSE proof broke, as the service's cose_rule does.
type COSEError struct {
	Rule string
	Msg  string
}

func (e *COSEError) Error() string { return "kel: key_event_cose (" + e.Rule + "): " + e.Msg }

func coseErr(rule, msg string) error { return &COSEError{Rule: rule, Msg: msg} }

type cborHead struct {
	major int
	value uint64
}

type cborReader struct {
	b []byte
	i int
}

func (r *cborReader) head(rule string) (cborHead, error) {
	if r.i >= len(r.b) {
		return cborHead{}, coseErr(rule, "the CBOR ends early")
	}
	ib := r.b[r.i]
	r.i++
	major, ai := int(ib>>5), ib&0x1f
	if major == 7 {
		return cborHead{}, coseErr(rule, "a float, a simple value or a break is not part of a key-event proof")
	}
	var v uint64
	switch {
	case ai < 24:
		v = uint64(ai)
	case ai <= 27:
		n := 1 << (ai - 24)
		if r.i+n > len(r.b) {
			return cborHead{}, coseErr(rule, "the CBOR ends early")
		}
		for k := 0; k < n; k++ {
			v = v<<8 | uint64(r.b[r.i])
			r.i++
		}
		min := map[byte]uint64{24: 24, 25: 0x100, 26: 0x10000, 27: 0x100000000}[ai]
		if v < min {
			return cborHead{}, coseErr("shape", "a CBOR head that is not minimal")
		}
		if v > 1<<62 {
			return cborHead{}, coseErr(rule, "a CBOR value out of range")
		}
	default:
		return cborHead{}, coseErr("shape", "an indefinite or reserved CBOR length")
	}
	return cborHead{major, v}, nil
}

func (r *cborReader) take(n uint64, rule string) ([]byte, error) {
	if n > uint64(len(r.b)-r.i) {
		return nil, coseErr(rule, "the CBOR ends early")
	}
	out := append([]byte(nil), r.b[r.i:r.i+int(n)]...)
	r.i += int(n)
	return out, nil
}

// ordered refuses a map key that is not after the last one in canonical order (shorter first, then bytewise).
func ordered(last, key []byte) error {
	if last != nil && (len(last) > len(key) || (len(last) == len(key) && bytes.Compare(last, key) >= 0)) {
		return coseErr("shape", "map keys are in canonical order with no duplicate")
	}
	return nil
}

// ParseCOSE reads a COSE proof under its shape rules, each named by the token its error carries
// (size, shape, unprotected, labels, alg, kid, hash, type, claims, payload, signature); the
// signature itself is not verified here.
func ParseCOSE(env []byte) (*COSEProof, error) {
	if len(env) == 0 || len(env) > MaxCOSE {
		return nil, coseErr("size", fmt.Sprintf("a COSE proof is 1..%d bytes; got %d", MaxCOSE, len(env)))
	}
	r := &cborReader{b: env}
	h, err := r.head("shape")
	if err != nil {
		return nil, err
	}
	if h.major != 6 || h.value != 18 {
		return nil, coseErr("shape", "a COSE proof is tag 18 (COSE_Sign1), exactly once")
	}
	if h, err = r.head("shape"); err != nil {
		return nil, err
	}
	if h.major != 4 || h.value != 4 {
		return nil, coseErr("shape", "a COSE_Sign1 is an array of four items")
	}
	if h, err = r.head("shape"); err != nil {
		return nil, err
	}
	if h.major != 2 {
		return nil, coseErr("shape", "the protected header is a byte string")
	}
	prot, err := r.take(h.value, "shape")
	if err != nil {
		return nil, err
	}
	at := r.i
	if h, err = r.head("shape"); err != nil {
		return nil, err
	}
	if h.major != 5 {
		return nil, coseErr("shape", "the unprotected header is a map")
	}
	if h.value != 0 || env[at] != 0xa0 {
		return nil, coseErr("unprotected", "the unprotected header is the empty map")
	}
	if h, err = r.head("payload"); err != nil {
		return nil, err
	}
	if h.major != 2 || h.value != 32 {
		return nil, coseErr("payload", "the payload is attached, the 32-byte SHA-256 of the statement")
	}
	payload, err := r.take(32, "payload")
	if err != nil {
		return nil, err
	}
	if h, err = r.head("shape"); err != nil {
		return nil, err
	}
	if h.major != 2 {
		return nil, coseErr("shape", "the signature is a byte string")
	}
	if h.value != 64 {
		return nil, coseErr("signature", fmt.Sprintf("an ES256 signature is the 64-byte r || s; got %d bytes", h.value))
	}
	sig, err := r.take(64, "signature")
	if err != nil {
		return nil, err
	}
	if r.i != len(env) {
		return nil, coseErr("shape", "bytes follow the COSE_Sign1")
	}
	rr, ss := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if rr.Sign() == 0 || rr.Cmp(p256N) >= 0 || ss.Sign() == 0 || ss.Cmp(p256N) >= 0 {
		return nil, coseErr("signature", "r and s are each in 1..n-1")
	}
	if ss.Cmp(halfN) > 0 {
		return &COSEProof{highS: true}, coseErr("signature", "the signature's s is above n/2 (high S)")
	}
	p := &COSEProof{Protected: prot, Payload: payload, Signature: sig}
	if err := p.protectedHeader(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *COSEProof) protectedHeader() error {
	r := &cborReader{b: p.Protected}
	h, err := r.head("shape")
	if err != nil {
		return err
	}
	if h.major != 5 {
		return coseErr("shape", "the protected header is a map")
	}
	var last []byte
	alg, hash, typ, cwt := false, false, false, false
	for i := uint64(0); i < h.value; i++ {
		start := r.i
		k, err := r.head("labels")
		if err != nil {
			return err
		}
		if k.major != 0 && k.major != 1 {
			return coseErr("labels", "a header label is an untagged integer")
		}
		key := p.Protected[start:r.i]
		if err := ordered(last, key); err != nil {
			return err
		}
		last = key
		label := int64(k.value)
		if k.major == 1 {
			label = -1 - label
		}
		switch label {
		case 1:
			v, err := r.head("alg")
			if err != nil {
				return err
			}
			if v.major != 1 || (v.value != 6 && v.value != 8) {
				return coseErr("alg", "alg (1) is the integer -7 (ES256) or -9 (ESP256)")
			}
			p.Alg, alg = -1-int(v.value), true
		case 4:
			v, err := r.head("kid")
			if err != nil {
				return err
			}
			if v.major != 2 || v.value != 32 {
				return coseErr("kid", "kid (4) is the 32-byte SHA-256 of the key's SPKI")
			}
			if p.Kid, err = r.take(32, "kid"); err != nil {
				return err
			}
		case 15:
			if p.Iss, err = p.claims(r); err != nil {
				return err
			}
			cwt = true
		case 258:
			v, err := r.head("hash")
			if err != nil {
				return err
			}
			if v.major != 1 || v.value != 15 {
				return coseErr("hash", "payload_hash_alg (258) is -16 (SHA-256)")
			}
			hash = true
		case 259:
			v, err := r.head("type")
			if err != nil {
				return err
			}
			if v.major != 3 || v.value != uint64(len(KeyEventContentType)) {
				return coseErr("type", "label 259 is the text "+KeyEventContentType)
			}
			t, err := r.take(v.value, "type")
			if err != nil {
				return err
			}
			if string(t) != KeyEventContentType {
				return coseErr("type", "label 259 is the text "+KeyEventContentType)
			}
			typ = true
		default:
			return coseErr("labels", fmt.Sprintf("the protected header holds label %d; a key-event proof carries exactly 1, 4, 15, 258 and 259", label))
		}
	}
	switch {
	case r.i != len(p.Protected):
		return coseErr("shape", "bytes follow the protected header map")
	case !alg:
		return coseErr("alg", "the protected header has no alg (1)")
	case p.Kid == nil:
		return coseErr("kid", "the protected header has no kid (4)")
	case !cwt:
		return coseErr("claims", "the protected header has no CWT claims (15) with iss")
	case !hash:
		return coseErr("hash", "the protected header has no payload_hash_alg (258)")
	case !typ:
		return coseErr("type", "the protected header has no label 259 naming the key-event type")
	}
	return nil
}

func (p *COSEProof) claims(r *cborReader) (string, error) {
	m, err := r.head("claims")
	if err != nil {
		return "", err
	}
	if m.major != 5 || m.value < 1 || m.value > 2 {
		return "", coseErr("claims", "CWT claims (15) is a map of iss (1) and, optionally, sub (2)")
	}
	var last []byte
	iss, hasIss := "", false
	for i := uint64(0); i < m.value; i++ {
		start := r.i
		k, err := r.head("claims")
		if err != nil {
			return "", err
		}
		if k.major != 0 || (k.value != 1 && k.value != 2) {
			return "", coseErr("claims", "CWT claims carry only iss (1) and sub (2)")
		}
		if err := ordered(last, r.b[start:r.i]); err != nil {
			return "", err
		}
		last = r.b[start:r.i]
		v, err := r.head("claims")
		if err != nil {
			return "", err
		}
		if v.major != 3 {
			return "", coseErr("claims", "iss and sub are untagged text strings")
		}
		t, err := r.take(v.value, "claims")
		if err != nil {
			return "", err
		}
		if !utf8.Valid(t) {
			return "", coseErr("claims", "a claim is valid UTF-8")
		}
		if k.value == 1 {
			iss, hasIss = string(t), true
		} else if string(t) != hex.EncodeToString(p.Payload) {
			return "", coseErr("claims", "sub (2) is the payload as 64 lowercase hex")
		}
	}
	if !hasIss {
		return "", coseErr("claims", "CWT claims (15) carry iss (1)")
	}
	return iss, nil
}

// SigStructure is the deterministic Sig_structure ["Signature1", protected, empty bstr, payload] the signature covers.
func (p *COSEProof) SigStructure() []byte {
	var b bytes.Buffer
	b.WriteByte(0x84)
	b.WriteByte(0x6a)
	b.WriteString("Signature1")
	n := len(p.Protected)
	switch {
	case n < 24:
		b.WriteByte(0x40 + byte(n))
	case n < 0x100:
		b.WriteByte(0x58)
		b.WriteByte(byte(n))
	default:
		b.WriteByte(0x59)
		b.WriteByte(byte(n >> 8))
		b.WriteByte(byte(n))
	}
	b.Write(p.Protected)
	b.WriteByte(0x40)
	b.WriteByte(0x58)
	b.WriteByte(32)
	b.Write(p.Payload)
	return b.Bytes()
}

// KidNames reports whether the proof's kid is the key digest newKey (64 lowercase hex).
func (p *COSEProof) KidNames(newKey string) bool {
	want, err := hex.DecodeString(newKey)
	return err == nil && IsDigest(newKey) && subtle.ConstantTimeCompare(p.Kid, want) == 1
}

// storableProof is the stored-event rule: DER on any signed kind, COSE only on an adopt icp or a rot to the committed
// key, naming its key.
func storableProof(slot []byte, kind Kind, auth Authority, newKey string) error {
	switch FormOf(slot) {
	case FormNone:
		return nil
	case FormDER:
		if !IsCanonicalSignature(slot) {
			return errors.New("kel: a key-event signature is strict DER, low S, P-256")
		}
		return nil
	case FormCOSE:
		if !(kind == ICP && auth == Adopt) && !(kind == ROT && auth == ByKey) {
			return errors.New("kel: a COSE proof proves only an adopt icp or a rot to the committed key")
		}
		p, err := ParseCOSE(slot)
		if err != nil {
			return err
		}
		if !p.KidNames(newKey) {
			return errors.New("kel: the COSE proof's kid is not the event's key")
		}
		return nil
	}
	return errors.New("kel: a key-event proof is DER (0x30) or COSE_Sign1 (0xd2)")
}

// verifyCOSE checks a COSE proof by the key in spkiDER over statement.
func verifyCOSE(spkiDER, statement, env []byte) SignatureCheck {
	key, err := ParseSPKI(spkiDER)
	if err != nil {
		return SigMalformedKey
	}
	p, err := ParseCOSE(env)
	if err != nil {
		if p != nil && p.highS {
			return SigHighS
		}
		return SigMalformedSignature
	}
	kid := sha256.Sum256(spkiDER)
	if subtle.ConstantTimeCompare(p.Kid, kid[:]) != 1 || statement == nil {
		return SigBad
	}
	sum := sha256.Sum256(statement)
	if subtle.ConstantTimeCompare(p.Payload, sum[:]) != 1 {
		return SigBad
	}
	digest := sha256.Sum256(p.SigStructure())
	r, s := new(big.Int).SetBytes(p.Signature[:32]), new(big.Int).SetBytes(p.Signature[32:])
	if !ecdsa.Verify(key, digest[:], r, s) {
		return SigBad
	}
	return SigValid
}
