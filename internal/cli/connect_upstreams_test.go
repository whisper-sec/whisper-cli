// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"reflect"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/egress"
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

// "upstreams" is the list of real-DNS resolvers as host:port elsewhere in the platform
// (network.upstreams in an installation file). Those parse cleanly as egress endpoints, so a
// connect answer carrying a column of that name gives no alternates, whatever it holds;
// egress_hosts is still read.
func TestParseConnectEnvelopeIgnoresAnUpstreamsColumn(t *testing.T) {
	// The collision is real: resolver addresses read as egress endpoints if they reach the parser.
	resolvers := []any{"[2001:db8::53]:53", "192.0.2.53:53"}
	if got := egress.ParseUpstreams(resolvers); !reflect.DeepEqual(got, []string{"[2001:db8::53]:53", "192.0.2.53:53"}) {
		t.Fatalf("ParseUpstreams(%v) = %v; the premise of this test changed", resolvers, got)
	}
	for _, v := range []any{
		// The realistic collision: resolver host:port values, which ParseUpstreams would accept.
		resolvers,
		"[2001:db8::53]:53, 192.0.2.53:53",
		[]any{"AS219419", "AS13335"},
		[]any{float64(174), float64(3356)},
		"174, 3356",
		[]any{"egress-ns1.example:443"},
	} {
		res := connectResult()
		res.Columns = append(res.Columns, "upstreams")
		res.Rows[0] = append(res.Rows[0], v)
		ce, err := parseConnectEnvelope(res)
		if err != nil {
			t.Fatal(err)
		}
		if ce.upstreamAlternates != nil {
			t.Fatalf("upstreams %v was read as egress hosts: %v", v, ce.upstreamAlternates)
		}
	}
	res := connectResult()
	res.Columns = append(res.Columns, "upstreams", "egress_hosts")
	res.Rows[0] = append(res.Rows[0], resolvers, "egress-ns2.example")
	ce, err := parseConnectEnvelope(res)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"egress-ns2.example:443"}; !reflect.DeepEqual(ce.upstreamAlternates, want) {
		t.Fatalf("egress_hosts beside upstreams: %v", ce.upstreamAlternates)
	}
}
