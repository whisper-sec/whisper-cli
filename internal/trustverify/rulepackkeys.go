// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package trustverify

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// rulePackAnchorLabel is the owner label under which an installation publishes
// the Ed25519 keys that sign its rule packs:
//
//	_whisper-rulepack.<zone>. IN TXT "v=whisper1; k=ed25519; p=<base64 X.509-SPKI-DER>"
//
// The same DKIM-style contract as _whisper-ledger, without the C2SP name: a
// rule pack is not a signed note. One TXT per key; the RRset is the whole set,
// so a key roll is "publish the new key, sign with it, retire the old".
const rulePackAnchorLabel = "_whisper-rulepack"

// ErrNoRulePackZone is RulePackKeys' answer for an empty zone: the rule
// channel has no default zone, so there is nothing to look up.
var ErrNoRulePackZone = errors.New("rule-pack keys: no zone configured")

// RulePackKeys returns the rule-pack signing keys from the DNSSEC-validated
// _whisper-rulepack.<zone> TXT RRset. There is no default zone: an empty zone
// is ErrNoRulePackZone and no query is made. It is fail-closed: an RRset that
// does not validate, or validates and holds no parseable key, is an error and
// the caller trusts nothing from DNS.
func (v *Validator) RulePackKeys(ctx context.Context, zone string) ([]ed25519.PublicKey, error) {
	zone = strings.TrimSpace(zone)
	if strings.TrimSuffix(zone, ".") == "" {
		return nil, ErrNoRulePackZone
	}
	name := dns.Fqdn(rulePackAnchorLabel + "." + strings.TrimSuffix(zone, "."))
	rrs, err := v.ValidateRRSet(ctx, name, dns.TypeTXT)
	if err != nil {
		return nil, fmt.Errorf("rule-pack keys at %s: %w", trimDot(name), err)
	}
	var keys []ed25519.PublicKey
	for _, s := range txtStrings(rrs) {
		if k, ok := parseRulePackKeyTXT(s); ok {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("rule-pack keys at %s: the validated TXT RRset held no parseable ed25519 key", trimDot(name))
	}
	return keys, nil
}

// parseRulePackKeyTXT reads one "v=whisper1; k=ed25519; p=<spki>" string.
func parseRulePackKeyTXT(s string) (ed25519.PublicKey, bool) {
	tags := parseTagList(s)
	if tags["v"] != whisperKeyVersion || !strings.EqualFold(tags["k"], "ed25519") {
		return nil, false
	}
	der, err := base64.StdEncoding.DecodeString(tags["p"])
	if err != nil {
		return nil, false
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, false
	}
	raw, ok := pub.(ed25519.PublicKey)
	if !ok || len(raw) != ed25519.PublicKeySize {
		return nil, false
	}
	return raw, true
}

// RulePackZoneSignedOnline reports whether zone is one Whisper signs with
// online keys (DefaultKeyAnchorZone or a name under it). A key read from such
// a zone proves only that whoever holds those online keys published it, so
// the rule channel trusts it only when the same key is also pinned: the zone
// narrows the pinned set, it never adds to it.
func RulePackZoneSignedOnline(zone string) bool {
	z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	return z == DefaultKeyAnchorZone || strings.HasSuffix(z, "."+DefaultKeyAnchorZone)
}
