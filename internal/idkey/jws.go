// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package idkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"unicode/utf8"
)

// The PRODUCER half of the per-agent signature that `whisper verify --signature` checks: a
// compact ES256 JWS (RFC 7515, attached payload) under the agent's own identity key, the key its
// _whisper-agentkey TXT and its DANE-EE TLSA both describe. The verifier lives in
// internal/trustverify (VerifyES256, VerifyAgentSignature); this file only ever makes tokens that
// verifier accepts, and refuses to make one it would not.

// Signer is a key that can sign as an agent identity. The file-held Keypair is one; a key held
// in a hardware store (the Mac's Secure Enclave) is another, and it never hands its private half
// to this process. Both answer the same three questions.
type Signer interface {
	// SPKI is the DER SubjectPublicKeyInfo of the public half: the bytes the kid is the SHA-256 of.
	SPKI() []byte
	// SignMessage signs msg with ECDSA P-256 over SHA-256(msg) and returns the ASN.1 DER
	// signature. It takes the message, not a digest, because that is the one shape every store
	// offers (a Secure Enclave key signs a message with ecdsaSignatureMessageX962SHA256).
	SignMessage(msg []byte) ([]byte, error)
	// Store names where the private half lives, for the line that tells a user which store
	// signed ("file", "secure-enclave").
	Store() string
}

// StoreFile is the Store of a key held in a file under the identity directory.
const StoreFile = "file"

// SignMessage signs msg as Signer: ECDSA P-256 over SHA-256(msg), strict DER.
func (k *Keypair) SignMessage(msg []byte) ([]byte, error) {
	if k == nil || k.Private == nil {
		return nil, errors.New("idkey: no key to sign with")
	}
	sum := sha256.Sum256(msg)
	der, err := ecdsa.SignASN1(rand.Reader, k.Private, sum[:])
	if err != nil {
		return nil, errors.New("idkey: could not sign the message")
	}
	return der, nil
}

// Store reports that a Keypair's private half is a file on this host.
func (k *Keypair) Store() string { return StoreFile }

// KID is the kid a Signer's tokens carry: the lowercase-hex SHA-256 of its SPKI. The verifier
// derives the same value from the published key, and it is also the DANE-EE (3 1 1) association
// value, which is what lets a verifier tie the signing key to the agent's TLSA.
func KID(s Signer) string {
	sum := sha256.Sum256(s.SPKI())
	return hex.EncodeToString(sum[:])
}

// MaxJWSPayload bounds what SignCompactES256 signs. A signature is something people paste and
// resolvers carry in text, so a payload this large is a mistake, never a use.
const MaxJWSPayload = 1 << 20

// SignCompactES256 returns payload as a compact ES256 JWS, header {"alg":"ES256","kid":<KID>}.
// Conservative in what it emits: the key must be EC P-256, the signature is the fixed 64-byte
// JOSE R||S form, and it is checked against the public key before it is returned, so a store
// that signs with some other key, or returns garbage, never produces a token.
func SignCompactES256(s Signer, payload []byte) (string, error) {
	if s == nil {
		return "", errors.New("idkey: no key to sign with")
	}
	if len(payload) == 0 {
		return "", errors.New("idkey: nothing to sign (the payload is empty)")
	}
	if len(payload) > MaxJWSPayload {
		return "", fmt.Errorf("idkey: the payload is %d bytes; a signature carries at most %d", len(payload), MaxJWSPayload)
	}
	pub, err := p256Public(s.SPKI())
	if err != nil {
		return "", err
	}
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}{"ES256", KID(s)})
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	der, err := s.SignMessage([]byte(input))
	if err != nil {
		return "", fmt.Errorf("idkey: the %s key did not sign: %w", s.Store(), err)
	}
	raw, err := joseSignature(der)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(input))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])) {
		return "", fmt.Errorf("idkey: the %s key returned a signature its own public key does not verify", s.Store())
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(raw), nil
}

// p256Public parses spki and insists on an EC P-256 key, the only kind an ES256 kid can name.
func p256Public(spki []byte) (*ecdsa.PublicKey, error) {
	pk, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, errors.New("idkey: the signing key's public half is not a valid SubjectPublicKeyInfo")
	}
	pub, ok := pk.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("idkey: ES256 needs an EC P-256 key")
	}
	return pub, nil
}

// joseSignature converts an ASN.1 DER ECDSA signature to the 64-byte R||S that JWS requires
// (RFC 7518 section 3.4), each half left-padded to 32 bytes.
func joseSignature(der []byte) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil || len(rest) != 0 || sig.R == nil || sig.S == nil ||
		sig.R.Sign() <= 0 || sig.S.Sign() <= 0 || sig.R.BitLen() > 256 || sig.S.BitLen() > 256 {
		return nil, errors.New("idkey: the key store returned a malformed ECDSA signature")
	}
	out := make([]byte, 64)
	sig.R.FillBytes(out[:32])
	sig.S.FillBytes(out[32:])
	return out, nil
}

// MessageClaims is the payload of a signed message. The verifier attributes a signature to a
// NAME only through a claim that names the signer (fqdn/signer or address), because one public
// key can be published under two agent names; so a message always carries at least one, and the
// kid it was signed under. Field order is the wire order.
type MessageClaims struct {
	Signer   string `json:"signer,omitempty"`
	Address  string `json:"address,omitempty"`
	Kid      string `json:"kid"`
	IssuedAt int64  `json:"iat"`
	Message  string `json:"message"`
}

// SignedMessage is a signed message: the token, and the exact payload bytes inside it, so a
// caller can show the user precisely what was signed.
type SignedMessage struct {
	Token   string
	Payload []byte
	Kid     string
	Store   string
}

// SignMessageAs signs c.Message as s. It fills the kid from the key and normalises the claims
// (an fqdn loses its trailing dot, an address is written canonically), and it refuses what the
// verifier would refuse rather than emit a token that cannot verify: no signer claim, an address
// that is not a plain IPv6 /128, or a message that is not UTF-8 (JSON would silently turn the bad
// bytes into U+FFFD and the signature would cover something other than what was given).
func SignMessageAs(s Signer, c MessageClaims) (*SignedMessage, error) {
	if s == nil {
		return nil, errors.New("idkey: no key to sign with")
	}
	c.Signer = strings.TrimSuffix(strings.TrimSpace(c.Signer), ".")
	c.Address = strings.TrimSpace(c.Address)
	if a := c.Address; a != "" {
		addr, err := netip.ParseAddr(a)
		if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
			return nil, fmt.Errorf("idkey: %q is not an agent's IPv6 address", a)
		}
		c.Address = addr.String()
	}
	if c.Signer == "" && c.Address == "" {
		return nil, errors.New("idkey: a signed message must name its signer (an fqdn or an address);" +
			" without one a verifier can tie the bytes to a key but not to an agent")
	}
	if !utf8.ValidString(c.Message) {
		return nil, errors.New("idkey: the message is not UTF-8 text; sign binary content with `whisper sign file`")
	}
	c.Kid = KID(s)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // the payload is shown to the user; keep <, > and & readable
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	payload := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	token, err := SignCompactES256(s, payload)
	if err != nil {
		return nil, err
	}
	return &SignedMessage{Token: token, Payload: payload, Kid: c.Kid, Store: s.Store()}, nil
}
