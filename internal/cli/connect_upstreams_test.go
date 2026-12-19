// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"reflect"
	"strings"
	"testing"
)

// Today's connect answer names one egress. The list form of the answer is read when present,
// and the bearer is never taken from it.
func TestParseConnectEnvelopeReadsEgressAlternates(t *testing.T) {
	ce, err := parseConnectEnvelope(connectResult())
	if err != nil {
		t.Fatal(err)
	}
	if ce.upstreamAlternates != nil {
		t.Fatalf("no list, no alternates: %v", ce.upstreamAlternates)
	}
	res := connectResult()
	res.Columns = append(res.Columns, "egress_endpoints")
	res.Rows[0] = append(res.Rows[0], []any{"https://w:et_other@egress-ns1.example:443", "egress-ns2.example"})
	ce, err = parseConnectEnvelope(res)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"egress-ns1.example:443", "egress-ns2.example:443"}; !reflect.DeepEqual(ce.upstreamAlternates, want) {
		t.Fatalf("alternates %v", ce.upstreamAlternates)
	}
	if ce.bearer != "et_secretbearer" || strings.Contains(strings.Join(ce.upstreamAlternates, ","), "et_") {
		t.Fatal("the bearer comes from the primary only and never rides the list")
	}
}
