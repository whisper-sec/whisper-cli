// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package trustverify

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// The per-agent hybrid encryption key, a DNSSEC-signed TXT under the agent's own name:
//
//	_whisper-kem.<agent-fqdn>. IN TXT "v=whisper1; k=mlkem768-p256; p=<base64 public key>"
//
// p is the MLKEM768-P256 public key exactly as draft-ietf-hpke-pq writes it: the 1184-octet ML-KEM-768
// encapsulation key, then the 65-octet uncompressed point of the agent's P-256 identity key. Both halves ride in one
// record, so a cache can never pair a new half with an old one. The value is longer than one character-string; the
// strings of the record are joined.

const (
	// KemKeyLabel is the owner label of an agent's hybrid encryption key.
	KemKeyLabel = "_whisper-kem"
	// KemKeyLen is the length of an MLKEM768-P256 public key.
	KemKeyLen = 1184 + 65
	// kemKeyAlgorithm is the k= tag of the one hybrid this version speaks.
	kemKeyAlgorithm = "mlkem768-p256"
)

// ValidateKemKey reads an agent's hybrid encryption key and proves it against the root anchor. A nil key with a nil
// error means that DNSSEC proves the agent publishes none. Everything else is an error: a lookup that fails, an
// absence that is not proven, records of which none is a kind this version reads, or two keys of one kind.
func (v *Validator) ValidateKemKey(ctx context.Context, fqdn string) ([]byte, error) {
	name := strings.TrimSpace(fqdn)
	if name == "" {
		return nil, fmt.Errorf("encryption key: no agent name to read it for")
	}
	owner := KemKeyLabel + "." + dns.Fqdn(name)
	p, err := v.validateOrDeny(ctx, v.res.Query, owner, dns.TypeTXT)
	if err != nil {
		return nil, err
	}
	if p.absent {
		return nil, nil
	}
	var key []byte
	kinds := 0
	for _, rr := range p.rrs {
		t, ok := rr.(*dns.TXT)
		if !ok {
			continue
		}
		var value strings.Builder
		for _, s := range t.Txt {
			value.Write(txtOctets(s))
		}
		k, ours, err := parseKemKey(value.String())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", trimDot(owner), err)
		}
		if !ours {
			continue // a later kind, published beside ours for newer readers
		}
		if kinds++; kinds > 1 {
			return nil, fmt.Errorf("%s publishes more than one %s key; an agent has one", trimDot(owner), kemKeyAlgorithm)
		}
		key = k
	}
	if key == nil {
		return nil, fmt.Errorf("%s publishes no key of a kind this version of whisper can use; a newer one may",
			trimDot(owner))
	}
	return key, nil
}

// parseKemKey reads one record value; the second result is false for a record of another version or algorithm. Tag order
// and white space are free and unknown tags are skipped, so the record can grow; our own kind must be exact.
func parseKemKey(value string) (key []byte, ours bool, err error) {
	tags := map[string]string{}
	twice := ""
	for _, part := range strings.Split(value, ";") {
		tag, val, ok := strings.Cut(part, "=")
		if tag = strings.TrimSpace(tag); !ok || tag == "" {
			continue
		}
		if _, seen := tags[tag]; seen {
			twice = tag
			continue
		}
		tags[tag] = strings.TrimSpace(val)
	}
	if tags["v"] != whisperKeyVersion || tags["k"] != kemKeyAlgorithm {
		return nil, false, nil
	}
	if twice != "" {
		return nil, true, fmt.Errorf("the tag %q is there twice", twice)
	}
	key, err = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(tags["p"]), ""))
	if err != nil {
		return nil, true, fmt.Errorf("the key is not base64: %w", err)
	}
	if len(key) != KemKeyLen {
		return nil, true, fmt.Errorf("the key has %d octets, want %d", len(key), KemKeyLen)
	}
	return key, true, nil
}
