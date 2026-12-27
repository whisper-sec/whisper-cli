// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay_test

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/relay"
)

func listOf(t *testing.T, rows ...[2]json.RawMessage) []byte {
	t.Helper()
	type pj struct {
		A json.RawMessage `json:"a"`
		B json.RawMessage `json:"b"`
	}
	in := struct {
		Version int  `json:"version"`
		Pairs   []pj `json:"pairs"`
	}{Version: 1}
	for _, r := range rows {
		in.Pairs = append(in.Pairs, pj{A: r[0], B: r[1]})
	}
	b, _ := json.Marshal(in)
	return b
}

func TestList_AcceptsGoodRowsAndSkipsEachBadOne(t *testing.T) {
	a, b, c := newKeys(t), newKeys(t), newKeys(t)
	good := [2]json.RawMessage{a.side(t), b.side(t)}

	// A binding signed under another label (a row signature replayed as a binding) is refused.
	wrongLabel := relay.MarshalSide(c.id.digest, [][]byte{c.id.spki(t)}, c.pub,
		c.id.sign(t, "whalenet-v1/row", relay.BindingPayload(c.id.digest, c.pub)), c.proof(t))
	// A binding for another tunnel key is refused.
	_, otherKey := newX25519(t)
	wrongKey := relay.MarshalSide(c.id.digest, [][]byte{c.id.spki(t)}, otherKey,
		c.id.sign(t, relay.LabelTunnelBinding, relay.BindingPayload(c.id.digest, c.pub)), c.proof(t))
	// A binding by another identity's key is refused.
	stranger := newIdentity(t)
	wrongSigner := relay.MarshalSide(c.id.digest, [][]byte{c.id.spki(t)}, c.pub,
		stranger.sign(t, relay.LabelTunnelBinding, relay.BindingPayload(c.id.digest, c.pub)), c.proof(t))
	l, err := relay.ParseList(listOf(t, good,
		[2]json.RawMessage{a.side(t), wrongLabel},
		[2]json.RawMessage{a.side(t), wrongKey},
		[2]json.RawMessage{a.side(t), wrongSigner},
		[2]json.RawMessage{a.side(t), json.RawMessage(`{"identity":"zz"}`)},
		[2]json.RawMessage{a.side(t), a.side(t)}, // a node paired with itself
		good,                                     // a duplicate pair
	))
	if err != nil {
		t.Fatal(err)
	}
	must(t, len(l.Pairs) == 1 && l.Rejected == 6, "kept %d, rejected %d", len(l.Pairs), l.Rejected)
	p := l.Pairs[0]
	must(t, string(p.Sides[0].Identity[:]) < string(p.Sides[1].Identity[:]), "the sides are not ordered Ilo < Ihi")
	must(t, p.Tag == relay.PairTag(b.id.digest, a.id.digest), "the tag is not the pair tag")
}

// While a key rotation overlaps, a binding by the previous head verifies.
func TestList_ABindingByThePreviousHeadVerifies(t *testing.T) {
	a, b := newKeys(t), newKeys(t)
	next := newIdentity(t)
	sig := a.id.sign(t, relay.LabelTunnelBinding, relay.BindingPayload(a.id.digest, a.pub)) // by the old head
	side := relay.MarshalSide(a.id.digest, [][]byte{next.spki(t), a.id.spki(t)}, a.pub, sig, a.proof(t))
	l, err := relay.ParseList(listOf(t, [2]json.RawMessage{side, b.side(t)}))
	must(t, err == nil && len(l.Pairs) == 1, "a previous-head binding was refused: %v %+v", err, l)
	only := relay.MarshalSide(a.id.digest, [][]byte{next.spki(t)}, a.pub, sig, a.proof(t))
	l, _ = relay.ParseList(listOf(t, [2]json.RawMessage{only, b.side(t)}))
	must(t, len(l.Pairs) == 0, "a binding by a key the row does not list verified")
}

// claims is k's own signature over another node's tunnel key, with whatever proof it can show.
func claims(t *testing.T, k keys, tunnelKey [relay.KeySize]byte, proof []byte) json.RawMessage {
	t.Helper()
	return relay.MarshalSide(k.id.digest, [][]byte{k.id.spki(t)}, tunnelKey,
		k.id.sign(t, relay.LabelTunnelBinding, relay.BindingPayload(k.id.digest, tunnelKey)), proof)
}

// An identity that signed a tunnel key it does not hold gets no pair with it, whatever it shows, and the case counts.
func TestList_ATunnelKeyGoesOnlyWithTheIdentityThatHoldsIt(t *testing.T) {
	victim, peer, thief, c := newKeys(t), newKeys(t), newKeys(t), newKeys(t)
	own, err := relay.ProveHolder(thief.priv, thief.id.digest)
	must(t, err == nil, "%v", err)
	for name, proof := range map[string][]byte{
		"none":                           nil,
		"the holder's, copied":           victim.proof(t),
		"one of its own key":             own,
		"its identity key's, not a hold": thief.id.sign(t, relay.LabelTunnelHolder, relay.BindingPayload(thief.id.digest, victim.pub)),
	} {
		l, err := relay.ParseList(listOf(t,
			[2]json.RawMessage{claims(t, thief, victim.pub, proof), c.side(t)}, // the claim comes first
			[2]json.RawMessage{victim.side(t), peer.side(t)}))
		must(t, err == nil && len(l.Pairs) == 1 && l.Pairs[0].Tag == relay.PairTag(victim.id.digest, peer.id.digest),
			"%s: the pairs are %+v, %v", name, l.Pairs, err)
		must(t, l.Rejected == 1 && l.SharedKeys == 1, "%s: rejected %d, shared %d", name, l.Rejected, l.SharedKeys)
	}
	l, _ := relay.ParseList(listOf(t, [2]json.RawMessage{victim.side(t), peer.side(t)}, [2]json.RawMessage{victim.side(t), c.side(t)}))
	must(t, len(l.Pairs) == 2 && l.SharedKeys == 0, "a node with two pairs shares its key with nobody: %+v", l)
}

// The control plane checks the same bytes.
func TestVerifyHolder_AKnownProof(t *testing.T) {
	var id relay.Digest
	for i := range id {
		id[i] = byte(i)
	}
	key, _ := base64.StdEncoding.DecodeString("ELYkmBbQWTZLSj/aJX5p6YXO0d6MLH1oFCzGb4JIGkk=")
	proof, _ := base64.StdEncoding.DecodeString("jL8nAtAAtMDemG9CeHPpAELy+p9HaUgjiLDvjqSH8bwTOMv31nrBSGFvzusSxCjobG5AooFmH3POtNBnPcH5DA==")
	must(t, relay.VerifyHolder(id, [relay.KeySize]byte(key), proof), "a known proof does not check")
	id[0] ^= 1
	must(t, !relay.VerifyHolder(id, [relay.KeySize]byte(key), proof), "it checks for another identity")
}

func TestList_AnUnreadableListIsAnError(t *testing.T) {
	for name, in := range map[string]string{
		"not json":      "{",
		"wrong version": `{"version":2,"pairs":[]}`,
		"no version":    `{"pairs":[]}`,
	} {
		if _, err := relay.ParseList([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	l, err := relay.ParseList([]byte(`{"version":1,"pairs":[]}`))
	must(t, err == nil && len(l.Pairs) == 0, "an empty list is a good list")
}

func TestEndpoint_IsDerivedAlikeFromEitherEnd(t *testing.T) {
	var lo, hi relay.Digest
	lo[0], hi[0] = 1, 2
	tag := relay.PairTag(lo, hi)
	must(t, tag == relay.PairTag(hi, lo), "the pair tag depends on which end computes it")
	ep, err := relay.EndpointV6(netip.MustParsePrefix("2001:db8:77::/96"), 4500, tag)
	must(t, err == nil, "%v", err)
	a := ep.Addr().As16()
	must(t, netip.MustParsePrefix("2001:db8:77::/96").Contains(ep.Addr()) && ep.Port() == 4500, "endpoint %s left its site", ep)
	must(t, a[12] == tag[28] && a[13] == tag[29] && a[14] == tag[30] && a[15] == tag[31], "the host part is not the low 32 bits of H")
	v4, err := relay.EndpointV4(netip.MustParseAddr("192.0.2.1"), tag)
	must(t, err == nil, "%v", err)
	want := 49152 + (uint16(tag[30])<<8|uint16(tag[31]))%16384
	must(t, v4.Port() == want && v4.Port() >= 49152, "port %d, want %d", v4.Port(), want)
	for _, bad := range []string{"2001:db8::/64", "192.0.2.0/24", "::ffff:192.0.2.0/96"} {
		_, err := relay.EndpointV6(netip.MustParsePrefix(bad), 4500, tag)
		must(t, err != nil && strings.Contains(err.Error(), "/96"), "%s accepted as a site", bad)
	}
	_, err = relay.EndpointV4(netip.MustParseAddr("2001:db8::1"), tag)
	must(t, err != nil, "an IPv6 address accepted as an IPv4 site")
}

func TestNew_RefusesASiteItCannotServe(t *testing.T) {
	priv, _ := newX25519(t)
	for name, cfg := range map[string]relay.Config{
		"no site":    {},
		"v6 no port": {V6Site: netip.MustParsePrefix("2001:db8::/96")},
		"v6 not /96": {V6Site: netip.MustParsePrefix("2001:db8::/64"), V6Port: 1},
		"v4 is v6":   {V4Site: netip.MustParseAddr("2001:db8::1")},
	} {
		if _, err := relay.New(cfg, priv); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
