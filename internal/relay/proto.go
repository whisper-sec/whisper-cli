// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Package relay is the whalenet ciphertext relay: a relayed pair runs ONE
// WireGuard session end to end between its two nodes, and the relay forwards that session's datagrams
// without holding any key that could open them.
//
// The package is the relay's whole program. It parses the four WireGuard message types only as far as
// their cleartext headers (type, indices, mac1) and links BLAKE2s, X25519 and HKDF-SHA256 for its own
// hello protocol. It imports no WireGuard device code and no AEAD; guard_test.go fails the build if it
// ever does.
//
// This file is the wire format both ends share: the relay hello, its MACs and the hello key.
package relay

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"net/netip"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/curve25519"
)

// KeySize is the length of every X25519 key the relay deals in: tunnel keys and relay keys alike.
const KeySize = 32

// MACSize is the length of the hello and nonce MACs: keyed BLAKE2s-256 truncated to 16 bytes.
const MACSize = 16

// CookieSize is the random value a node puts in every hello and every relay reply echoes.
const CookieSize = 8

// BootIDSize is the random id a relay process holds for its life and puts in every nonce reply.
const BootIDSize = 8

// helloLabel is the HKDF info prefix for the per-relay hello key, and the domain that keeps the second
// Diffie-Hellman on a WireGuard static key from meaning anything in a WireGuard session.
const helloLabel = "whalenet-v1/relay-hello"

// Relay control messages lead with magic 'W' and version 1. WireGuard's own messages lead with a
// little-endian type 1 to 4 followed by three zero bytes, so the first byte alone tells them apart.
const (
	ctlMagic   = 'W'
	ctlVersion = 1
)

// Control message kinds (the third byte).
const (
	kindNonceRequest = 1 // node -> relay: "what nonce does my source get"
	kindNonceReply   = 2 // relay -> node: the nonce, the source the relay saw, its boot id
	kindHello        = 3 // node -> relay: tunnel key, relay id, nonce, MAC under k
	kindAnswer       = 4 // relay -> node: the outcome of a hello
)

// Answer codes carried in kindAnswer.
const (
	AnswerVerified        byte = 1
	AnswerUnknownKey      byte = 2 // the tunnel key is not on the relay's list (yet)
	AnswerUnknownRelayKey byte = 3 // the relay id the hello named is not one the relay holds
)

// Message sizes. A nonce request is padded so that the reply it causes is never larger than it: the relay
// amplifies nothing: a nonce reply is never larger than the hello that caused it.
const (
	nonceRequestSize = 64
	nonceReplySize   = 4 + CookieSize + BootIDSize + MACSize + 16 + 2 // 54
	helloSize        = 4 + CookieSize + KeySize + KeySize + MACSize + MACSize
	answerSize       = 4 + 4 + CookieSize + MACSize + BootIDSize // 40
)

// IsControl reports whether a datagram is a relay control message rather than WireGuard.
func IsControl(b []byte) bool {
	return len(b) >= 4 && b[0] == ctlMagic && b[1] == ctlVersion
}

func ctlHeader(kind byte) [4]byte { return [4]byte{ctlMagic, ctlVersion, kind, 0} }

// NonceRequest is the node's first message to a relay endpoint.
type NonceRequest struct {
	Cookie [CookieSize]byte
}

// Marshal pads the request to its fixed size.
func (m NonceRequest) Marshal() []byte {
	b := make([]byte, nonceRequestSize)
	h := ctlHeader(kindNonceRequest)
	copy(b, h[:])
	copy(b[4:], m.Cookie[:])
	return b
}

// NonceReply carries the source-bound nonce back to the node.
type NonceReply struct {
	Cookie   [CookieSize]byte
	BootID   [BootIDSize]byte
	Nonce    [MACSize]byte
	Observed netip.AddrPort
}

// Marshal encodes the reply.
func (m NonceReply) Marshal() []byte {
	b := make([]byte, nonceReplySize)
	h := ctlHeader(kindNonceReply)
	copy(b, h[:])
	o := 4
	o += copy(b[o:], m.Cookie[:])
	o += copy(b[o:], m.BootID[:])
	o += copy(b[o:], m.Nonce[:])
	a := m.Observed.Addr().As16()
	o += copy(b[o:], a[:])
	binary.BigEndian.PutUint16(b[o:], m.Observed.Port())
	return b
}

// Hello proves to a relay that the sender holds the private half of a listed tunnel key.
type Hello struct {
	Cookie    [CookieSize]byte
	TunnelKey [KeySize]byte
	RelayID   [KeySize]byte
	Nonce     [MACSize]byte
	MAC       [MACSize]byte
}

// Marshal encodes the hello. At 108 bytes it is larger than any answer to it.
func (m Hello) Marshal() []byte {
	b := make([]byte, helloSize)
	h := ctlHeader(kindHello)
	copy(b, h[:])
	o := 4
	o += copy(b[o:], m.Cookie[:])
	o += copy(b[o:], m.TunnelKey[:])
	o += copy(b[o:], m.RelayID[:])
	o += copy(b[o:], m.Nonce[:])
	copy(b[o:], m.MAC[:])
	return b
}

// Answer is the relay's outcome for a hello. It echoes the hello's MAC and cookie, neither of which an
// off-path sender saw, so a node ignores any answer that does not carry both.
type Answer struct {
	Code     byte
	Cookie   [CookieSize]byte
	HelloMAC [MACSize]byte
	BootID   [BootIDSize]byte
}

// Marshal encodes the answer.
func (m Answer) Marshal() []byte {
	b := make([]byte, answerSize)
	h := ctlHeader(kindAnswer)
	copy(b, h[:])
	b[4] = m.Code
	o := 8
	o += copy(b[o:], m.Cookie[:])
	o += copy(b[o:], m.HelloMAC[:])
	copy(b[o:], m.BootID[:])
	return b
}

// ErrMalformed is every parse failure: a short, long or unknown control message.
var ErrMalformed = errors.New("relay: malformed control message")

// ParseControl decodes one control message into exactly one of the four types. A datagram of the wrong
// size for its kind is malformed: the sizes are fixed, so there is nothing to be liberal about and a
// length mismatch is never padding.
func ParseControl(b []byte) (any, error) {
	if !IsControl(b) || b[3] != 0 {
		return nil, ErrMalformed
	}
	switch b[2] {
	case kindNonceRequest:
		if len(b) != nonceRequestSize {
			return nil, ErrMalformed
		}
		var m NonceRequest
		copy(m.Cookie[:], b[4:])
		return m, nil
	case kindNonceReply:
		if len(b) != nonceReplySize {
			return nil, ErrMalformed
		}
		var m NonceReply
		o := 4
		o += copy(m.Cookie[:], b[o:])
		o += copy(m.BootID[:], b[o:])
		o += copy(m.Nonce[:], b[o:])
		var a [16]byte
		o += copy(a[:], b[o:])
		m.Observed = netip.AddrPortFrom(netip.AddrFrom16(a).Unmap(), binary.BigEndian.Uint16(b[o:]))
		return m, nil
	case kindHello:
		if len(b) != helloSize {
			return nil, ErrMalformed
		}
		var m Hello
		o := 4
		o += copy(m.Cookie[:], b[o:])
		o += copy(m.TunnelKey[:], b[o:])
		o += copy(m.RelayID[:], b[o:])
		o += copy(m.Nonce[:], b[o:])
		copy(m.MAC[:], b[o:])
		return m, nil
	case kindAnswer:
		if len(b) != answerSize || b[5] != 0 || b[6] != 0 || b[7] != 0 {
			return nil, ErrMalformed
		}
		m := Answer{Code: b[4]}
		if m.Code < AnswerVerified || m.Code > AnswerUnknownRelayKey {
			return nil, ErrMalformed
		}
		o := 8
		o += copy(m.Cookie[:], b[o:])
		o += copy(m.HelloMAC[:], b[o:])
		copy(m.BootID[:], b[o:])
		return m, nil
	}
	return nil, ErrMalformed
}

// mac16 is keyed BLAKE2s-256 over the parts, truncated to 16 bytes.
func mac16(key []byte, parts ...[]byte) [MACSize]byte {
	h, err := blake2s.New256(key)
	if err != nil {
		// Only a key over 32 bytes errors, and every key here is 32 bytes by construction.
		panic("relay: bad MAC key length")
	}
	for _, p := range parts {
		h.Write(p)
	}
	var out [MACSize]byte
	copy(out[:], h.Sum(nil))
	return out
}

// addrPortBytes is the 18-byte form of a source that every MAC binds: the 16-byte address (v4 mapped)
// and the big-endian port. The text form is never used, so two spellings of one address cannot differ.
func addrPortBytes(ap netip.AddrPort) []byte {
	a := ap.Addr().Unmap().As16()
	b := make([]byte, 18)
	copy(b, a[:])
	binary.BigEndian.PutUint16(b[16:], ap.Port())
	return b
}

// HelloMAC is MAC(k, nonce || source || relay id), what a hello carries and the relay checks.
func HelloMAC(k [KeySize]byte, nonce [MACSize]byte, source netip.AddrPort, relayID [KeySize]byte) [MACSize]byte {
	return mac16(k[:], nonce[:], addrPortBytes(source), relayID[:])
}

// ErrLowOrder is an all-zero X25519 output (RFC 7748 section 6.1), refused on both sides.
var ErrLowOrder = errors.New("relay: X25519 output is all zero")

// HelloKey derives the per-relay hello key both ends share:
// k = HKDF-SHA256(ikm = X25519(private, peer public), info = label || tunnel public || relay public).
// The node calls it with its tunnel private key and the relay's public key, the relay with its own private
// key and the listed tunnel public key; both pass the same tunnelPub and relayPub.
func HelloKey(private, peerPublic, tunnelPub, relayPub [KeySize]byte) ([KeySize]byte, error) {
	var k [KeySize]byte
	shared, err := curve25519.X25519(private[:], peerPublic[:])
	if err != nil {
		// x/crypto refuses the all-zero output itself; the check below is ours, so the property does not
		// rest on a library detail.
		return k, ErrLowOrder
	}
	var zero [KeySize]byte
	if subtle.ConstantTimeCompare(shared, zero[:]) == 1 {
		return k, ErrLowOrder
	}
	info := make([]byte, 0, len(helloLabel)+2*KeySize)
	info = append(info, helloLabel...)
	info = append(info, tunnelPub[:]...)
	info = append(info, relayPub[:]...)
	out, err := hkdf.Key(func() hash.Hash { return sha256.New() }, shared, nil, string(info), KeySize)
	if err != nil {
		return k, err
	}
	copy(k[:], out)
	return k, nil
}

// PublicKey is the X25519 public half of a private key.
func PublicKey(private [KeySize]byte) ([KeySize]byte, error) {
	var pub [KeySize]byte
	p, err := curve25519.X25519(private[:], curve25519.Basepoint)
	if err != nil {
		return pub, err
	}
	copy(pub[:], p)
	return pub, nil
}
