// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// directory.go is the list of relays a node reads: which there are, where they answer, and the key each proves a
// node's source under. Every entry is signed by the witness, so whoever hands the list over cannot put a relay on
// it. A relay whose key is being rotated has two entries for one site; a key that was revoked has an entry that
// says so, which takes it off at once.

// LabelRelayKey is the label of a directory entry's signature.
const LabelRelayKey = "whalenet-v1/relay-key"

const (
	entryVersion = 1
	maxEntries   = 256
	maxName      = 63
)

// Entry is one relay key and the site it serves.
type Entry struct {
	Name     string `json:"name"`
	Key      string `json:"key"`       // base64, the relay's id
	IssuedMs int64  `json:"issued_ms"` // a later one is the newer key
	Revoked  bool   `json:"revoked,omitempty"`
	V6Site   string `json:"v6_site,omitempty"` // the site's /96
	V6Port   uint16 `json:"v6_port,omitempty"`
	V4Site   string `json:"v4_site,omitempty"`
	Sig      string `json:"sig"`
}

// Site is one relay, with the keys a node may prove its source under, the newest first.
type Site struct {
	Name   string
	IDs    [][KeySize]byte
	V6Site netip.Prefix
	V6Port uint16
	V4Site netip.Addr
}

// Endpoints is a pair's endpoints at the site, the IPv6 one first.
func (s Site) Endpoints(tag [32]byte) []netip.AddrPort {
	var out []netip.AddrPort
	if s.V6Site.IsValid() {
		if ep, err := EndpointV6(s.V6Site, s.V6Port, tag); err == nil {
			out = append(out, ep)
		}
	}
	if s.V4Site.IsValid() {
		if ep, err := EndpointV4(s.V4Site, tag); err == nil {
			out = append(out, ep)
		}
	}
	return out
}

// read checks an entry's fields and gives the site, the key and the bytes its signature covers.
func (e Entry) read() (site Site, id [KeySize]byte, payload []byte, err error) {
	b, err := decodeB64(e.Key)
	if err != nil || len(b) != KeySize {
		return site, id, nil, errors.New("the relay key is not 32 bytes of base64")
	}
	copy(id[:], b)
	if len(e.Name) == 0 || len(e.Name) > maxName || e.IssuedMs <= 0 {
		return site, id, nil, errors.New("a relay needs a name of at most 63 bytes and the time it was issued")
	}
	for _, c := range e.Name {
		if c <= ' ' || c > '~' {
			return site, id, nil, errors.New("a relay's name is printable ASCII without spaces")
		}
	}
	site.Name = e.Name
	var v6 [16]byte
	var v4 [4]byte
	if e.V6Site != "" {
		p, perr := netip.ParsePrefix(e.V6Site)
		if perr != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 96 || e.V6Port == 0 {
			return site, id, nil, errors.New("an IPv6 relay site is a /96 and a port")
		}
		site.V6Site, site.V6Port, v6 = p.Masked(), e.V6Port, p.Masked().Addr().As16()
	}
	if e.V4Site != "" {
		a, aerr := netip.ParseAddr(e.V4Site)
		if aerr != nil || !a.Is4() {
			return site, id, nil, errors.New("an IPv4 relay site is one address")
		}
		site.V4Site, v4 = a, a.As4()
	}
	if e.V6Site == "" && e.V4Site == "" {
		return site, id, nil, errors.New("a relay needs an IPv6 or an IPv4 site")
	}
	payload = append(payload, entryVersion)
	payload = append(payload, id[:]...)
	payload = binary.BigEndian.AppendUint64(payload, uint64(e.IssuedMs))
	if e.Revoked {
		payload = append(payload, 1)
	} else {
		payload = append(payload, 0)
	}
	payload = append(payload, v6[:]...)
	payload = binary.BigEndian.AppendUint16(payload, site.V6Port)
	payload = append(payload, v4[:]...)
	payload = append(payload, byte(len(e.Name)))
	payload = append(payload, e.Name...)
	return site, id, payload, nil
}

// Sign makes the witness's signature over the entry.
func (e Entry) Sign(witness *ecdsa.PrivateKey) (Entry, error) {
	_, _, payload, err := e.read()
	if err != nil {
		return e, err
	}
	sum := sha256.Sum256(SignedBytes(LabelRelayKey, payload))
	sig, err := ecdsa.SignASN1(rand.Reader, witness, sum[:])
	if err != nil {
		return e, err
	}
	e.Sig = base64.StdEncoding.EncodeToString(sig)
	return e, nil
}

// ParseDirectory reads the relays out of {version, relays}. An entry that does not read, or that none of the
// witness's keys signed, is left out and counted. A list that cannot be read at all is an error, and the caller
// keeps the one it has. gone holds the keys this witness ever revoked, and the ones in this list are added: an older
// list does not bring a revoked key back. It may be nil for one reading.
func ParseDirectory(b []byte, witness []*ecdsa.PublicKey, gone map[[KeySize]byte]bool) (sites []Site, refused int, err error) {
	var in struct {
		Version int               `json:"version"`
		Relays  []json.RawMessage `json:"relays"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, 0, fmt.Errorf("relay: the list of relays is not JSON: %w", err)
	}
	if in.Version != 1 || len(in.Relays) > maxEntries {
		return nil, 0, fmt.Errorf("relay: a list of relays of version %d with %d entries is not one this client reads", in.Version, len(in.Relays))
	}
	type signed struct {
		site   Site
		id     [KeySize]byte
		issued int64
	}
	var good []signed
	if gone == nil {
		gone = map[[KeySize]byte]bool{}
	}
	for _, raw := range in.Relays {
		var e Entry
		if json.Unmarshal(raw, &e) != nil {
			refused++
			continue
		}
		site, id, payload, rerr := e.read()
		sig, serr := decodeB64(e.Sig)
		if rerr != nil || serr != nil || !verifyAny(witness, SignedBytes(LabelRelayKey, payload), sig) {
			refused++
			continue
		}
		if e.Revoked {
			gone[id] = true
			continue
		}
		good = append(good, signed{site, id, e.IssuedMs})
	}
	slices.SortStableFunc(good, func(a, b signed) int { return cmp.Compare(b.issued, a.issued) })
	for _, g := range good {
		if gone[g.id] {
			continue
		}
		i := slices.IndexFunc(sites, func(s Site) bool {
			return s.V6Site == g.site.V6Site && s.V6Port == g.site.V6Port && s.V4Site == g.site.V4Site
		})
		if i < 0 {
			g.site.IDs = [][KeySize]byte{g.id}
			sites = append(sites, g.site)
		} else if !slices.Contains(sites[i].IDs, g.id) {
			sites[i].IDs = append(sites[i].IDs, g.id)
		}
	}
	return sites, refused, nil
}

func verifyAny(keys []*ecdsa.PublicKey, signed, sig []byte) bool {
	sum := sha256.Sum256(signed)
	return slices.ContainsFunc(keys, func(k *ecdsa.PublicKey) bool { return k != nil && ecdsa.VerifyASN1(k, sum[:], sig) })
}
