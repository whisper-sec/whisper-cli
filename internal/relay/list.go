// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/whisper-sec/whisper-cli/internal/xeddsa"
)

// list.go is the one thing the relay reads from the plane: the permitted pair list. Per pair, the two
// identity digests, the identity public keys (the chain's head, and the previous head while a key rotation
// overlaps) and the two current tunnel public keys. Each tunnel key comes with two signatures: the identity's over
// the key (the binding), and the key's own over the identity (the holder proof). The first says that the identity
// chose the key, the second that it holds it. Public keys and signatures only: no private key, PSK or ciphertext is
// in this read.

// Signature labels, which keep each signed type apart. Every signature an identity key makes for whalenet is over
// label || 0x00 || payload, so no signed object can be replayed as another type.
const (
	LabelTunnelBinding = "whalenet-v1/tunnel-binding"
	// LabelTunnelHolder is the one label a tunnel key signs under, and no identity key ever does.
	LabelTunnelHolder = "whalenet-v1/tunnel-holder"
	// ReservedPrefix is the prefix only whalenet objects may carry. Every other signer on the same keys
	// refuses bytes that begin with it (idkey.SignStatement pins that refusal).
	ReservedPrefix = "whalenet-v1/"
)

// pairTagLabel domain-separates the pair tag from every other hash of the two digests.
const pairTagLabel = "whalenet-relay-v1"

// Digest is a node's identity digest: SHA-256 of its key chain's genesis event. It survives
// reconnects and identity-key rotations; the tunnel key survives neither.
type Digest [32]byte

// SignedBytes is label || 0x00 || payload, the exact bytes a whalenet signature covers.
func SignedBytes(label string, payload []byte) []byte {
	out := make([]byte, 0, len(label)+1+len(payload))
	out = append(out, label...)
	out = append(out, 0)
	return append(out, payload...)
}

// BindingPayload is what a tunnel binding signs: the identity digest, then the tunnel public key.
func BindingPayload(identity Digest, tunnelKey [KeySize]byte) []byte {
	out := make([]byte, 0, 64)
	out = append(out, identity[:]...)
	return append(out, tunnelKey[:]...)
}

// VerifyBinding checks a tunnel binding (ECDSA P-256 over SHA-256, ASN.1) against any of the identity keys,
// which are the chain's head and, during an overlap, the previous head.
func VerifyBinding(keys []*ecdsa.PublicKey, identity Digest, tunnelKey [KeySize]byte, sig []byte) bool {
	return verifyAny(keys, SignedBytes(LabelTunnelBinding, BindingPayload(identity, tunnelKey)), sig)
}

// ProveHolder signs, with the tunnel private key itself, that whoever has this identity holds the key. Anybody can
// name a public key; only its holder can make this.
func ProveHolder(tunnelPrivate [KeySize]byte, identity Digest) ([]byte, error) {
	pub, err := PublicKey(tunnelPrivate)
	if err != nil {
		return nil, err
	}
	return xeddsa.Sign(tunnelPrivate, SignedBytes(LabelTunnelHolder, BindingPayload(identity, pub)))
}

// VerifyHolder checks what ProveHolder made, from the tunnel public key alone.
func VerifyHolder(identity Digest, tunnelKey [KeySize]byte, proof []byte) bool {
	return xeddsa.Verify(tunnelKey, SignedBytes(LabelTunnelHolder, BindingPayload(identity, tunnelKey)), proof)
}

// PairTag is H = SHA-256("whalenet-relay-v1" || Ilo || Ihi), with the two digests ordered bytewise. Everyone
// computes it alike, so nothing is written or replicated to agree on a pair's relay endpoint.
func PairTag(a, b Digest) [32]byte {
	lo, hi := a, b
	if bytes.Compare(lo[:], hi[:]) > 0 {
		lo, hi = hi, lo
	}
	h := sha256.New()
	h.Write([]byte(pairTagLabel))
	h.Write(lo[:])
	h.Write(hi[:])
	var t [32]byte
	copy(t[:], h.Sum(nil))
	return t
}

// tagLow32 is the low 32 bits of H, the host part of a pair's IPv6 endpoint.
func tagLow32(tag [32]byte) uint32 { return binary.BigEndian.Uint32(tag[28:32]) }

// tagPort is 49152 + (H mod 16384), a pair's IPv4 port.
func tagPort(tag [32]byte) uint16 { return 49152 + binary.BigEndian.Uint16(tag[30:32])&0x3FFF }

// EndpointV6 is a pair's IPv6 endpoint at a relay site: the site's /96 plus the low 32 bits of H.
func EndpointV6(site netip.Prefix, port uint16, tag [32]byte) (netip.AddrPort, error) {
	if !site.Addr().Is6() || site.Addr().Is4In6() || site.Bits() != 96 {
		return netip.AddrPort{}, errors.New("relay: an IPv6 relay site is a /96")
	}
	a := site.Masked().Addr().As16()
	binary.BigEndian.PutUint32(a[12:], tagLow32(tag))
	return netip.AddrPortFrom(netip.AddrFrom16(a), port), nil
}

// EndpointV4 is a pair's IPv4 endpoint at a relay site: the site's address and port 49152 + (H mod 16384).
func EndpointV4(site netip.Addr, tag [32]byte) (netip.AddrPort, error) {
	if !site.Unmap().Is4() {
		return netip.AddrPort{}, errors.New("relay: an IPv4 relay site is one address")
	}
	return netip.AddrPortFrom(site.Unmap(), tagPort(tag)), nil
}

// Side is one node of a permitted pair, validated.
type Side struct {
	Identity  Digest
	Keys      []*ecdsa.PublicKey
	TunnelKey [KeySize]byte
}

// Pair is one permitted pair, its sides ordered Ilo < Ihi.
type Pair struct {
	Tag   [32]byte
	Sides [2]Side
}

// List is a validated pair list. Rejected counts the entries refused (a bad encoding, or a binding or holder proof
// that does not verify): each is skipped on its own, so one bad row never costs the relay the rest of the list.
// SharedKeys counts the tunnel keys that more than one identity names, in refused rows too.
type List struct {
	Pairs      []Pair
	Rejected   int
	SharedKeys int
}

// wire forms, as the plane serves them.
type listJSON struct {
	Version int        `json:"version"`
	Pairs   []pairJSON `json:"pairs"`
}

type pairJSON struct {
	A sideJSON `json:"a"`
	B sideJSON `json:"b"`
}

type sideJSON struct {
	Identity     string   `json:"identity"`      // hex, 64 characters
	IdentityKeys []string `json:"identity_keys"` // base64 DER SPKI: the head, then the previous head
	TunnelKey    string   `json:"tunnel_key"`    // base64, 32 bytes
	Binding      string   `json:"binding"`       // base64 ASN.1 ECDSA signature
	Holder       string   `json:"holder"`        // base64 XEdDSA signature by the tunnel key
}

// ParseList validates a pair list. A list that is not JSON, or of an unknown version, is an error (the
// caller keeps its last good list); a bad row is skipped and counted.
func ParseList(b []byte) (*List, error) {
	var in listJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, fmt.Errorf("relay: pair list is not JSON: %w", err)
	}
	if in.Version != 1 {
		return nil, fmt.Errorf("relay: pair list version %d is not 1", in.Version)
	}
	out := &List{}
	seen := map[[32]byte]bool{}
	namedBy, shared := map[[KeySize]byte]Digest{}, map[[KeySize]byte]bool{}
	for _, p := range in.Pairs {
		a, errA := parseSide(p.A)
		b, errB := parseSide(p.B)
		for _, s := range []Side{a, b} {
			if s.TunnelKey == ([KeySize]byte{}) {
				continue // it did not read
			}
			if first, ok := namedBy[s.TunnelKey]; !ok {
				namedBy[s.TunnelKey] = s.Identity
			} else if first != s.Identity {
				shared[s.TunnelKey] = true
			}
		}
		if errA != nil || errB != nil || a.Identity == b.Identity || a.TunnelKey == b.TunnelKey {
			out.Rejected++
			continue
		}
		if bytes.Compare(a.Identity[:], b.Identity[:]) > 0 {
			a, b = b, a
		}
		tag := PairTag(a.Identity, b.Identity)
		if seen[tag] {
			out.Rejected++
			continue
		}
		seen[tag] = true
		out.Pairs = append(out.Pairs, Pair{Tag: tag, Sides: [2]Side{a, b}})
	}
	out.SharedKeys = len(shared)
	return out, nil
}

func decodeB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// parseSide reads one side. With an error, what was read before it is still in the answer.
func parseSide(s sideJSON) (Side, error) {
	var out Side
	d, err := hex.DecodeString(strings.TrimSpace(s.Identity))
	if err != nil || len(d) != 32 {
		return out, errors.New("identity digest")
	}
	copy(out.Identity[:], d)
	if len(s.IdentityKeys) == 0 || len(s.IdentityKeys) > 2 {
		return out, errors.New("identity keys")
	}
	for _, k := range s.IdentityKeys {
		der, err := decodeB64(k)
		if err != nil {
			return out, errors.New("identity key encoding")
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return out, errors.New("identity key")
		}
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok || ec.Curve != elliptic.P256() {
			return out, errors.New("identity key is not P-256")
		}
		out.Keys = append(out.Keys, ec)
	}
	tk, err := decodeB64(s.TunnelKey)
	if err != nil || len(tk) != KeySize {
		return out, errors.New("tunnel key")
	}
	copy(out.TunnelKey[:], tk)
	var zero [KeySize]byte
	if out.TunnelKey == zero {
		return out, errors.New("tunnel key is zero")
	}
	sig, err := decodeB64(s.Binding)
	if err != nil || !VerifyBinding(out.Keys, out.Identity, out.TunnelKey, sig) {
		return out, errors.New("binding")
	}
	proof, err := decodeB64(s.Holder)
	if err != nil || !VerifyHolder(out.Identity, out.TunnelKey, proof) {
		return out, errors.New("holder proof")
	}
	return out, nil
}

// MarshalSide is the plane's wire form of one side, for tests and for the plane's own writer.
func MarshalSide(identity Digest, identityKeysDER [][]byte, tunnelKey [KeySize]byte, binding, holder []byte) json.RawMessage {
	keys := make([]string, len(identityKeysDER))
	for i, k := range identityKeysDER {
		keys[i] = base64.StdEncoding.EncodeToString(k)
	}
	b, _ := json.Marshal(sideJSON{
		Identity:     hex.EncodeToString(identity[:]),
		IdentityKeys: keys,
		TunnelKey:    base64.StdEncoding.EncodeToString(tunnelKey[:]),
		Binding:      base64.StdEncoding.EncodeToString(binding),
		Holder:       base64.StdEncoding.EncodeToString(holder),
	})
	return b
}
