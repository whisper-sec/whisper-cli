// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package trustverify

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The private-use name .internal is a negative trust anchor (RFC 7646) for the in-process
// validator. A member answer under it is never judged against the root's denial.

type ntaCountingResolver struct{ calls int }

func (r *ntaCountingResolver) Query(context.Context, string, uint16) (*dns.Msg, error) {
	r.calls++
	return nil, errors.New("no network in this test")
}

func TestNamesUnderInternalAreNeverValidatedOrFetched(t *testing.T) {
	res := &ntaCountingResolver{}
	v := NewValidator(res, nil, time.Now())
	for _, n := range []string{"db-01.acme.internal", "ACME.Internal.", "internal."} {
		_, err := v.ValidateRRSet(context.Background(), n, dns.TypeAAAA)
		if !errors.Is(err, ErrNegativeTrustAnchor) {
			t.Fatalf("%s: want the NTA error, got %v", n, err)
		}
	}
	if res.calls != 0 {
		t.Fatalf("a name under the NTA must never be fetched, got %d queries", res.calls)
	}
}

func TestTheAnchorCoversInternalAndNothingThatMerelyEndsInIt(t *testing.T) {
	for n, want := range map[string]bool{
		"internal":            true,
		"x.internal.":         true,
		"notinternal.":        false,
		"internal.example.":   false,
		"whisper.online.":     false,
		"a.internal.example.": false,
	} {
		if got := UnderNegativeTrustAnchor(n); got != want {
			t.Fatalf("%s: got %v want %v", n, got, want)
		}
	}
}

func TestANameOutsideTheAnchorIsStillFetched(t *testing.T) {
	res := &ntaCountingResolver{}
	v := NewValidator(res, nil, time.Now())
	if _, err := v.ValidateRRSet(context.Background(), "example.com", dns.TypeAAAA); errors.Is(err, ErrNegativeTrustAnchor) {
		t.Fatal("example.com is not under the anchor")
	}
	if res.calls != 1 {
		t.Fatalf("want one fetch, got %d", res.calls)
	}
}
