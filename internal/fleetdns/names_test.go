// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package fleetdns

import (
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The member answers on the member's own CLI: a reachable host's AAAA, NXDOMAIN with no NSEC for
// anything else under the fleet, and never a synthesised A record.

var (
	db01 = netip.MustParseAddr("2a04:2a01:8000::a1")
	web  = netip.MustParseAddr("2a04:2a01:8000::b2")
)

func snap() *Snapshot {
	return NewSnapshot([]string{"acme.internal", "old"}, map[string]netip.Addr{"db-01": db01, "Web": web})
}

func ask(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = true
	return m
}

func soaOf(t *testing.T, rrs []dns.RR) *dns.SOA {
	t.Helper()
	if len(rrs) != 1 {
		t.Fatalf("want exactly one authority record, got %v", rrs)
	}
	s, ok := rrs[0].(*dns.SOA)
	if !ok {
		t.Fatalf("authority is not an SOA: %v", rrs[0])
	}
	return s
}

func TestAMemberGetsTheHostsAAAAWithAA0AD0AndTTL60(t *testing.T) {
	r := Answer(ask("DB-01.Acme.Internal", dns.TypeAAAA), snap())
	if r == nil || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Fatalf("want one AAAA, got %v", r)
	}
	a := r.Answer[0].(*dns.AAAA)
	if !a.AAAA.Equal(db01.AsSlice()) || a.Hdr.Ttl != TTL || a.Hdr.Name != "DB-01.Acme.Internal." {
		t.Fatalf("wrong AAAA: %v", a)
	}
	if r.Authoritative || r.AuthenticatedData {
		t.Fatal("a member answer must carry AA=0 and AD=0")
	}
}

func TestAnAbsentHostIsNxdomainWithAFleetScopedSoaAndNoNsec(t *testing.T) {
	r := Answer(ask("nope.acme.internal.", dns.TypeAAAA), snap())
	if r.Rcode != dns.RcodeNameError || len(r.Answer) != 0 {
		t.Fatalf("want NXDOMAIN, got %v", r)
	}
	s := soaOf(t, r.Ns)
	if s.Hdr.Name != "acme.internal." || s.Hdr.Ttl != TTL || s.Minttl != TTL {
		t.Fatalf("the SOA must be owned by the fleet domain with TTL and minimum 60: %v", s)
	}
	for _, rr := range append(r.Ns, r.Extra...) {
		if rr.Header().Rrtype == dns.TypeNSEC || rr.Header().Rrtype == dns.TypeNSEC3 {
			t.Fatal("a fleet negative never carries NSEC")
		}
	}
	if r.Authoritative {
		t.Fatal("AA must be 0 on a negative too")
	}
}

func TestANameBelowAHostIsNxdomain(t *testing.T) {
	if r := Answer(ask("x.db-01.acme.internal", dns.TypeAAAA), snap()); r.Rcode != dns.RcodeNameError {
		t.Fatalf("want NXDOMAIN, got %v", r)
	}
}

func TestAnAQuestionIsNodataNeverASynthesisedA(t *testing.T) {
	r := Answer(ask("db-01.acme.internal", dns.TypeA), snap())
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
		t.Fatalf("want NODATA, got %v", r)
	}
	soaOf(t, r.Ns)
}

func TestTheApexExistsAndHoldsOnlyItsSoa(t *testing.T) {
	r := Answer(ask("acme.internal", dns.TypeSOA), snap())
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Fatalf("want the SOA, got %v", r)
	}
	r = Answer(ask("acme.internal", dns.TypeAAAA), snap())
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
		t.Fatalf("want NODATA at the apex, got %v", r)
	}
}

func TestBothLabelsAnswerDuringARenameOverlap(t *testing.T) {
	for _, n := range []string{"web.acme.internal", "web.old.internal"} {
		if r := Answer(ask(n, dns.TypeAAAA), snap()); len(r.Answer) != 1 {
			t.Fatalf("%s must answer during the overlap, got %v", n, r)
		}
	}
	if got := snap().Domains(); len(got) != 2 || got[0] != "acme.internal" || got[1] != "old.internal" {
		t.Fatalf("domains current first: %v", got)
	}
}

func TestANameOutsideEveryFleetDomainIsNotOurs(t *testing.T) {
	for _, n := range []string{"example.com", "internal", "db-01.other.internal", "acme.internal.example"} {
		if r := Answer(ask(n, dns.TypeAAAA), snap()); r != nil {
			t.Fatalf("%s is not a fleet name, got %v", n, r)
		}
	}
}

func TestMalformedRequestsAreFormerrNeverAGuess(t *testing.T) {
	m := new(dns.Msg)
	m.Id = 7
	if r := Answer(m, snap()); r == nil || r.Rcode != dns.RcodeFormatError {
		t.Fatalf("no question must be FORMERR, got %v", r)
	}
	two := ask("db-01.acme.internal", dns.TypeAAAA)
	two.Question = append(two.Question, two.Question[0])
	if r := Answer(two, snap()); r.Rcode != dns.RcodeFormatError {
		t.Fatalf("two questions must be FORMERR, got %v", r)
	}
	chaos := ask("db-01.acme.internal", dns.TypeAAAA)
	chaos.Question[0].Qclass = dns.ClassCHAOS
	if r := Answer(chaos, snap()); r.Rcode != dns.RcodeFormatError {
		t.Fatalf("a non-IN class must be FORMERR, got %v", r)
	}
	if Answer(nil, snap()) != nil {
		t.Fatal("nil in, nil out")
	}
}

func TestBadInputIsDroppedFromTheSnapshot(t *testing.T) {
	s := NewSnapshot(
		[]string{"", "internal", "-bad-.internal", "a.b.internal", "Good.Internal."},
		map[string]netip.Addr{"ok": db01, "bad label": web, "v4": netip.MustParseAddr("192.0.2.1"), "": web})
	if d := s.Domains(); len(d) != 1 || d[0] != "good.internal" {
		t.Fatalf("only good.internal survives: %v", d)
	}
	if s.Hosts() != 1 {
		t.Fatalf("only the IPv6 host with a real label survives: %v", s.Labels())
	}
}

func TestAnEmptyStoreAnswersNothing(t *testing.T) {
	var st Store
	if Answer(ask("db-01.acme.internal", dns.TypeAAAA), st.Load()) != nil {
		t.Fatal("an empty store has no fleet domain")
	}
	st.Set(snap())
	if len(Answer(ask("db-01.acme.internal", dns.TypeAAAA), st.Load()).Answer) != 1 {
		t.Fatal("a set store answers")
	}
	st.Set(nil)
	if Answer(ask("db-01.acme.internal", dns.TypeAAAA), st.Load()) != nil {
		t.Fatal("clearing the store withdraws every name")
	}
}

func TestTheListenerAnswersFleetNamesAndRefusesEverythingElse(t *testing.T) {
	var st Store
	st.Set(snap())
	srv, err := Listen("127.0.0.1:0", &st)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	for _, network := range []string{"udp", "tcp"} {
		c := &dns.Client{Net: network, Timeout: 3 * time.Second}
		r, _, err := c.Exchange(ask("db-01.acme.internal", dns.TypeAAAA), srv.Addr())
		if err != nil || len(r.Answer) != 1 {
			t.Fatalf("%s: want the AAAA, got %v %v", network, r, err)
		}
		r, _, err = c.Exchange(ask("example.com", dns.TypeAAAA), srv.Addr())
		if err != nil || r.Rcode != dns.RcodeRefused {
			t.Fatalf("%s: an unrelated name must be REFUSED, never forwarded: %v %v", network, r, err)
		}
	}
}

func TestTheListenerBindsLoopbackOnly(t *testing.T) {
	var st Store
	if _, err := Listen("0.0.0.0:0", &st); err == nil {
		t.Fatal("a wildcard bind must be refused")
	}
	if _, err := Listen("not-an-address", &st); err == nil {
		t.Fatal("a malformed address must be refused")
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	var st Store
	srv, err := Listen("127.0.0.1:0", &st)
	if err != nil {
		t.Fatal(err)
	}
	srv.Close()
	srv.Close()
}
