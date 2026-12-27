// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay_test

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/relay"
)

func entry(t *testing.T, witness identity, name string, id [relay.KeySize]byte, issued int64, change func(*relay.Entry)) relay.Entry {
	t.Helper()
	e := relay.Entry{Name: name, Key: base64.StdEncoding.EncodeToString(id[:]), IssuedMs: issued,
		V6Site: "2001:db8:77::/96", V6Port: 4500, V4Site: "192.0.2.10"}
	if change != nil {
		change(&e)
	}
	e, err := e.Sign(witness.key)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func directory(t *testing.T, entries ...relay.Entry) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"version": 1, "relays": entries})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDirectory_ARotationHasTwoKeysAndARevocationTakesOneOff(t *testing.T) {
	w := newIdentity(t)
	keys := []*ecdsa.PublicKey{&w.key.PublicKey}
	_, old := newX25519(t)
	_, next := newX25519(t)
	_, far := newX25519(t)
	ams := entry(t, w, "ams1", old, 1000, nil)
	ams2 := entry(t, w, "ams1", next, 2000, nil)
	fra := entry(t, w, "fra1", far, 1500, func(e *relay.Entry) { e.V6Site, e.V6Port, e.V4Site = "", 0, "192.0.2.20" })

	sites, refused, err := relay.ParseDirectory(directory(t, ams, fra, ams2), keys, nil)
	must(t, err == nil && refused == 0 && len(sites) == 2, "%v, %d refused, %+v", err, refused, sites)
	must(t, len(sites[0].IDs) == 2 && sites[0].IDs[0] == next && sites[0].IDs[1] == old, "the newer key is not first: %+v", sites[0])
	tag := relay.PairTag(relay.Digest{1}, relay.Digest{2})
	eps := sites[0].Endpoints(tag)
	must(t, len(eps) == 2 && netip.MustParsePrefix("2001:db8:77::/96").Contains(eps[0].Addr()) && eps[1].Addr().Is4(), "%v", eps)
	must(t, len(sites[1].Endpoints(tag)) == 1, "%v", sites[1].Endpoints(tag))

	gone := entry(t, w, "ams1", old, 3000, func(e *relay.Entry) { e.Revoked = true })
	sites, _, err = relay.ParseDirectory(directory(t, ams, ams2, gone), keys, nil)
	must(t, err == nil && len(sites) == 1 && len(sites[0].IDs) == 1 && sites[0].IDs[0] == next, "%v %+v", err, sites)
	sites, _, err = relay.ParseDirectory(directory(t, ams, gone), keys, nil)
	must(t, err == nil && len(sites) == 0, "a site whose only key is revoked is still listed: %+v", sites)

	seen := map[[relay.KeySize]byte]bool{}
	_, _, err = relay.ParseDirectory(directory(t, ams, gone), keys, seen)
	must(t, err == nil && seen[old], "%v %v", err, seen)
	sites, _, err = relay.ParseDirectory(directory(t, ams, ams2), keys, seen)
	must(t, err == nil && len(sites) == 1 && len(sites[0].IDs) == 1 && sites[0].IDs[0] == next, "an older list brought the revoked key back: %v %+v", err, sites)
}

func TestDirectory_OnlyWhatTheWitnessSignedCounts(t *testing.T) {
	w, other := newIdentity(t), newIdentity(t)
	_, id := newX25519(t)
	good := entry(t, w, "ams1", id, 1000, nil)
	moved, renamed, revoked := good, good, good
	moved.V4Site = "192.0.2.66"
	renamed.Name = "ams2"
	revoked.Revoked = true
	forged := entry(t, other, "ams1", id, 1000, nil)
	odd := good
	odd.V6Site = "2001:db8:77::/64"
	sites, refused, err := relay.ParseDirectory(directory(t, moved, renamed, revoked, forged, odd, good), []*ecdsa.PublicKey{&w.key.PublicKey}, nil)
	must(t, err == nil && refused == 5 && len(sites) == 1 && len(sites[0].IDs) == 1, "%v, %d refused, %+v", err, refused, sites)
	for _, bad := range []string{``, `[]`, `{"version":2,"relays":[]}`} {
		if _, _, err := relay.ParseDirectory([]byte(bad), nil, nil); err == nil {
			t.Fatalf("%q was read as a list of relays", bad)
		}
	}
	if _, err := (relay.Entry{Name: "a b", Key: good.Key, IssuedMs: 1, V4Site: "192.0.2.1"}).Sign(w.key); err == nil {
		t.Fatal("a name with a space was signed")
	}
}
