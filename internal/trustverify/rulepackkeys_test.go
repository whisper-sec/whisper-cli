// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package trustverify

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestRulePackKeys_ValidatedRRsetYieldsEveryKey(t *testing.T) {
	const zone = "corp.example."
	h := buildHierarchy(t, zone, "_unused."+zone, strings.Repeat("ab", 32))
	a, aPub := ed25519SpkiB64(t)
	b, bPub := ed25519SpkiB64(t)
	p256, _ := p256SpkiB64(t)
	publishAnchorTXT(t, h, "_whisper-rulepack."+zone, []string{
		"v=whisper1; k=ed25519; p=" + a,
		"v=whisper1;k=ED25519;p=" + b,   // liberal spacing and case
		"v=whisper1; k=p256; p=" + p256, // wrong algorithm: ignored
		"v=whisper2; k=ed25519; p=" + a, // unknown version: ignored
		"garbage",
	})
	keys, err := h.validator().RulePackKeys(context.Background(), "corp.example")
	if err != nil {
		t.Fatalf("RulePackKeys: %v", err)
	}
	if len(keys) != 2 || !bytes.Equal(keys[0], aPub) || !bytes.Equal(keys[1], bPub) {
		t.Fatalf("want the two ed25519 keys, got %d", len(keys))
	}
}

func TestRulePackKeys_FailsClosedWithoutAValidatedKey(t *testing.T) {
	const zone = "corp.example."
	h := buildHierarchy(t, zone, "_unused."+zone, strings.Repeat("ab", 32))
	if _, err := h.validator().RulePackKeys(context.Background(), zone); err == nil {
		t.Fatalf("absent RRset must be an error")
	}
	publishAnchorTXT(t, h, "_whisper-rulepack."+zone, []string{"v=whisper1; k=ed25519; p=bm90LWEta2V5"})
	if _, err := h.validator().RulePackKeys(context.Background(), zone); err == nil {
		t.Fatalf("an RRset with no parseable key must be an error")
	}
}

func TestParseRulePackKeyTXT_RejectsBadMaterial(t *testing.T) {
	p256, _ := p256SpkiB64(t)
	for _, s := range []string{"", "v=whisper1; k=ed25519", "v=whisper1; k=ed25519; p=%%%", "v=whisper1; k=ed25519; p=" + p256} {
		if _, ok := parseRulePackKeyTXT(s); ok {
			t.Errorf("%q accepted", s)
		}
	}
}

// No default zone: an empty zone is refused before any query is made.
func TestRulePackKeys_EmptyZoneMakesNoQuery(t *testing.T) {
	v := NewValidator(noQueryResolver{t}, IANARootAnchors(), time.Now())
	for _, z := range []string{"", "  ", "."} {
		if _, err := v.RulePackKeys(context.Background(), z); !errors.Is(err, ErrNoRulePackZone) {
			t.Fatalf("zone %q: err = %v, want ErrNoRulePackZone", z, err)
		}
	}
}

func TestRulePackZoneSignedOnline(t *testing.T) {
	for z, want := range map[string]bool{
		"whisper.online": true, "Whisper.Online.": true, "rules.whisper.online": true,
		"notwhisper.online": false, "corp.example": false, "": false,
	} {
		if got := RulePackZoneSignedOnline(z); got != want {
			t.Errorf("%q: %v, want %v", z, got, want)
		}
	}
}

// noQueryResolver fails the test on any query.
type noQueryResolver struct{ t *testing.T }

func (f noQueryResolver) Query(_ context.Context, name string, _ uint16) (*dns.Msg, error) {
	f.t.Fatalf("unexpected DNS query for %s", name)
	return nil, errors.New("unreachable")
}
