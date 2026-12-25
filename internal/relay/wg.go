// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay

import (
	"crypto/subtle"
	"encoding/binary"

	"golang.org/x/crypto/blake2s"
)

// wg.go reads the cleartext header of a WireGuard message and nothing else: the type, the sender and
// receiver indices, and mac1. Every field read here is sent in the clear by the protocol itself; the
// encrypted fields are never touched, and nothing here could open them.

// WireGuard message types (the whitepaper, section 5.4).
const (
	wgInitiation = 1
	wgResponse   = 2
	wgCookie     = 3
	wgTransport  = 4
)

// WireGuard message sizes and the offset of mac1 in the two handshake messages.
const (
	wgInitiationSize   = 148
	wgResponseSize     = 92
	wgCookieSize       = 64
	wgTransportMinSize = 32
	wgInitiationMAC1   = 116
	wgResponseMAC1     = 60
)

// wgLabelMAC1 is WireGuard's mac1 label.
const wgLabelMAC1 = "mac1----"

// wgMessage is the cleartext header of one WireGuard datagram.
type wgMessage struct {
	typ      byte
	sender   uint32 // types 1 and 2
	receiver uint32 // types 2, 3 and 4
}

// parseWG returns the header of a well-formed WireGuard datagram. Anything else (a wrong size for its
// type, non-zero reserved bytes, an unknown type) is not WireGuard and is reported as such.
func parseWG(b []byte) (wgMessage, bool) {
	if len(b) < 4 || b[1] != 0 || b[2] != 0 || b[3] != 0 {
		return wgMessage{}, false
	}
	m := wgMessage{typ: b[0]}
	switch m.typ {
	case wgInitiation:
		if len(b) != wgInitiationSize {
			return m, false
		}
		m.sender = binary.LittleEndian.Uint32(b[4:8])
	case wgResponse:
		if len(b) != wgResponseSize {
			return m, false
		}
		m.sender = binary.LittleEndian.Uint32(b[4:8])
		m.receiver = binary.LittleEndian.Uint32(b[8:12])
	case wgCookie:
		if len(b) != wgCookieSize {
			return m, false
		}
		m.receiver = binary.LittleEndian.Uint32(b[4:8])
	case wgTransport:
		// No length-modulo check: WireGuard pads to 16 but never past the MTU, so a full-size packet's
		// length is the MTU's, not a multiple of 16.
		if len(b) < wgTransportMinSize {
			return m, false
		}
		m.receiver = binary.LittleEndian.Uint32(b[4:8])
	default:
		return m, false
	}
	return m, true
}

// mac1Key is HASH(LABEL_MAC1 || receiver static public key): the key a handshake message's mac1 is made
// under. It is a function of a public key, so knowing it proves only that the sender knew that key.
func mac1Key(pub [KeySize]byte) [blake2s.Size]byte {
	h, _ := blake2s.New256(nil)
	h.Write([]byte(wgLabelMAC1))
	h.Write(pub[:])
	var k [blake2s.Size]byte
	copy(k[:], h.Sum(nil))
	return k
}

// mac1Valid checks a type 1 or type 2 message's mac1 under the receiver's precomputed mac1 key.
func mac1Valid(b []byte, key [blake2s.Size]byte) bool {
	var off int
	switch {
	case len(b) == wgInitiationSize && b[0] == wgInitiation:
		off = wgInitiationMAC1
	case len(b) == wgResponseSize && b[0] == wgResponse:
		off = wgResponseMAC1
	default:
		return false
	}
	h, _ := blake2s.New128(key[:])
	h.Write(b[:off])
	return subtle.ConstantTimeCompare(h.Sum(nil), b[off:off+16]) == 1
}
