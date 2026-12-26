// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
)

// The pre-shared key slot: one whalenet PSK per WireGuard peer.
//
// WireGuard mixes a 32-byte pre-shared key into every handshake when both ends hold the same one,
// and the handshake fails when they hold different ones. The key itself comes from an ML-KEM
// exchange between the two nodes; this file is only the slot it is written into: one PSK per peer,
// set through the UAPI, carried by every document that CREATES a peer entry, and changed at an
// epoch boundary with an update_only write that leaves the running session alone (the next
// handshake, at most two minutes away, picks it up).
//
// Two rules hold here whatever the caller does:
//
//   - A PSK is never cleared. No all-zero key is written but openHandshakes' own: a pair that has had
//     a PSK is never installed without one again (the no-downgrade rule). A peer that leaves the
//     device takes its entry with it, and a peer that comes back brings its PSK on the row.
//   - The value is strict: exactly 64 lowercase or uppercase hex digits. Anything else is refused
//     before it can reach a UAPI document, where a stray newline would start a new directive.

// pskHexLen is a WireGuard pre-shared key in the UAPI's hex form.
const pskHexLen = 64

// errBadPSK is the one error a malformed key gets. It never carries the value.
var errBadPSK = errors.New("wireguard: a pre-shared key must be 32 bytes of hex")

// errZeroPSK refuses the all-zero key, which the UAPI reads as "no pre-shared key".
var errZeroPSK = errors.New("wireguard: an all-zero pre-shared key is no pre-shared key, and is refused")

// normalisePSK checks a hex PSK and returns it lowercase, the form the UAPI dump reports.
func normalisePSK(s string) (string, error) {
	if len(s) != pskHexLen {
		return "", errBadPSK
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return "", errBadPSK
	}
	zero := true
	for _, c := range b {
		if c != 0 {
			zero = false
			break
		}
	}
	if zero {
		return "", errZeroPSK
	}
	return strings.ToLower(s), nil
}

// rowPSK is a peer row's key normalised, and false for a row whose key is set but malformed: such a
// row is refused rather than armed without the key its pair holds.
func rowPSK(p Peer) (string, bool) {
	if p.PresharedKeyHex == "" {
		return "", true
	}
	psk, err := normalisePSK(p.PresharedKeyHex)
	return psk, err == nil
}

// pskLine is the UAPI directive for a held key, or "" for none. The caller has already normalised
// the value, so it is 64 hex digits and cannot inject a directive.
func pskLine(pskHex string) string {
	if pskHex == "" {
		return ""
	}
	return "preshared_key=" + pskHex + "\n"
}

// pskUpdateDoc changes one existing peer's PSK and nothing else. update_only, so a peer that has
// just been removed is not brought back by a rotation racing the removal.
func pskUpdateDoc(peerKeyHex, pskHex string) string {
	return "public_key=" + peerKeyHex + "\nupdate_only=true\n" + pskLine(pskHex)
}

// pskFor is the key held for a peer, or "" when it holds none.
func (t *Tunnel) pskFor(peerKeyHex string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.psk[peerKeyHex]
}

// notePSK records a key for a peer and reports whether it changed. Caller holds no lock.
func (t *Tunnel) notePSK(peerKeyHex, pskHex string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.psk == nil {
		t.psk = map[string]string{}
	}
	if t.psk[peerKeyHex] == pskHex {
		return false
	}
	t.psk[peerKeyHex] = pskHex
	if t.tap != nil {
		t.tap.slot(peerKeyHex, pskHex)
	}
	return true
}

// writePSK changes one existing peer's key on the device. Caller holds peerWrite.
func (t *Tunnel) writePSK(peerKeyHex, pskHex string) error {
	set := t.dev.IpcSet
	if t.pskSet != nil {
		set = t.pskSet
	}
	if err := set(pskUpdateDoc(peerKeyHex, pskHex)); err != nil {
		return errors.New("could not set the pre-shared key")
	}
	return nil
}

// shutHandshakes puts a key nobody has in a direct peer's slot, so that from this write until openHandshakes no
// handshake with it completes at either end: the far end refuses this end's answer, and this end the far
// end's. A session that is up is not touched. Caller holds peerWrite. The key is not remembered.
func (t *Tunnel) shutHandshakes(peerKeyHex string) error {
	var k [32]byte
	_, _ = rand.Read(k[:]) // it never fails (Go 1.24)
	return t.writePSK(peerKeyHex, hex.EncodeToString(k[:]))
}

// openHandshakes puts the peer's own slot back: the key its pair holds, or none for a pair that never had
// one. That is the one all-zero key this package writes, and it takes away only what shutHandshakes put
// there. Caller holds peerWrite since shutHandshakes, so no key can have come in between.
func (t *Tunnel) openHandshakes(peerKeyHex string) error {
	psk := t.pskFor(peerKeyHex)
	if psk == "" {
		psk = strings.Repeat("0", pskHexLen)
	}
	return t.writePSK(peerKeyHex, psk)
}

// pskChange is a peer whose row brought a new key: the one remembered before it, and the row's.
type pskChange struct{ peer, was, now string }

// restorePSK puts the remembered key back to what the device still holds after c's write failed, so the
// next refresh sees the row's key as new and writes it again. A key somebody else has set meanwhile stays.
func (t *Tunnel) restorePSK(c pskChange) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.psk[c.peer] != c.now {
		return
	}
	if c.was == "" {
		delete(t.psk, c.peer)
		return
	}
	t.psk[c.peer] = c.was
}

// forgetPSK drops a removed peer's entry. The box peer's is never dropped.
func (t *Tunnel) forgetPSK(peerKeyHex string) {
	if peerKeyHex == t.cfg.ServerPublicKeyHex {
		return
	}
	t.mu.Lock()
	delete(t.psk, peerKeyHex)
	if t.tap != nil {
		t.tap.forget(peerKeyHex)
	}
	t.mu.Unlock()
}

// SetPresharedKey sets the pre-shared key for one peer of this tunnel: the box peer (its public key
// is the config's ServerPublicKeyHex) or a direct peer. It is the write made at an epoch
// boundary: the running session is untouched and the next handshake uses the new key. The key is
// remembered, so a peer this tunnel later writes back fresh (a quiet, a re-arm) keeps it.
//
// It refuses an empty, malformed or all-zero key: there is no way to take a PSK away through this
// slot. A key for a peer the device does not hold is remembered and written when that peer is armed.
// A key is remembered only once the device took it: after a failed write the peer still has its old key,
// and the same call made again writes again.
func (t *Tunnel) SetPresharedKey(peerKeyHex, pskHex string) error {
	if t == nil {
		return errors.New("no tunnel")
	}
	if !hexKey(peerKeyHex) {
		return errors.New("wireguard: not a peer key")
	}
	psk, err := normalisePSK(pskHex)
	if err != nil {
		return err
	}
	t.peerWrite.Lock()
	defer t.peerWrite.Unlock()
	select {
	case <-t.stop:
		return errors.New("the tunnel has stopped")
	default:
	}
	if t.pskFor(peerKeyHex) == psk {
		return nil
	}
	if err := t.writePSK(peerKeyHex, psk); err != nil {
		return err
	}
	t.notePSK(peerKeyHex, psk)
	return nil
}

// PresharedKeyPeers is the set of peers (hex public key) the DEVICE reports a non-zero pre-shared key
// for, read from the UAPI dump: what `wg show <iface> preshared-keys` would list, without the values.
// It is what status reads, so it states what the device holds rather than what this process meant.
func (t *Tunnel) PresharedKeyPeers() (map[string]bool, error) {
	if t == nil || t.dev == nil {
		return nil, errors.New("no tunnel")
	}
	dump, err := t.dev.IpcGet()
	if err != nil {
		return nil, errors.New("could not read the tunnel's peers")
	}
	return parsePSKDump(dump), nil
}

// parsePSKDump reads which peers hold a non-zero preshared_key in a UAPI dump. Only the presence is
// kept; the value never leaves this function.
func parsePSKDump(dump string) map[string]bool {
	out := map[string]bool{}
	var cur string
	for _, line := range strings.Split(dump, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			cur = strings.TrimSpace(v)
			if _, seen := out[cur]; !seen {
				out[cur] = false
			}
		case "preshared_key":
			if cur == "" {
				continue
			}
			_, err := normalisePSK(strings.TrimSpace(v))
			out[cur] = err == nil
		}
	}
	return out
}

// hexKey reports whether s is a 32-byte key in hex.
func hexKey(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// bringUpPSKs is the keys a tunnel starts holding: the box peer's and each bring-up peer's, exactly
// what uapiConfig wrote, so a later quiet or re-arm writes the same key back.
func bringUpPSKs(cfg Config) map[string]string {
	out := map[string]string{}
	if psk, err := normalisePSK(cfg.ServerPresharedKeyHex); err == nil {
		out[cfg.ServerPublicKeyHex] = psk
	}
	for _, p := range cfg.Peers {
		if psk, ok := rowPSK(p); ok && psk != "" {
			out[p.PublicKeyHex] = psk
		}
	}
	return out
}
