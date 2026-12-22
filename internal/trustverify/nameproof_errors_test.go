// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package trustverify

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The name proof's state follows the type of the error that ended it, never a count of the
// lookups that failed while it ran.

// scriptedResolver answers like inner, except for the (name, qtype) pairs in script, which
// answer whatever their function returns. It counts the scripted lookups, so a test can show
// the lookup it scripted really happened.
type scriptedResolver struct {
	inner  Resolver
	script map[string]func() (*dns.Msg, error)
	hits   map[string]int
}

func newScriptedResolver(inner Resolver) *scriptedResolver {
	return &scriptedResolver{inner: inner, script: map[string]func() (*dns.Msg, error){}, hits: map[string]int{}}
}

func (r *scriptedResolver) on(name string, qtype uint16, answer func() (*dns.Msg, error)) {
	r.script[rkey(name, qtype)] = answer
}

func (r *scriptedResolver) Query(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	k := rkey(name, qtype)
	if answer, ok := r.script[k]; ok {
		r.hits[k]++
		return answer()
	}
	return r.inner.Query(ctx, name, qtype)
}

func rcodeMsg(rc int, answer ...dns.RR) func() (*dns.Msg, error) {
	return func() (*dns.Msg, error) {
		return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: rc}, Answer: answer}, nil
	}
}

func lookupErr(err error) func() (*dns.Msg, error) {
	return func() (*dns.Msg, error) { return nil, err }
}

// The error classes a resolver hands back, as the stub and net packages shape them.
var (
	errReadTimeout = &net.OpError{Op: "read", Net: "udp", Err: os.ErrDeadlineExceeded}
	errUnreachable = &net.OpError{Op: "dial", Net: "udp", Err: errors.New("connect: network is unreachable")}
	errRefusedConn = &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connect: connection refused")}
	errNoServer    = &net.DNSError{Err: "no such host", Name: "resolver.invalid", IsNotFound: true}
)

func TestNameProofStateFollowsTheLookupErrorsType(t *testing.T) {
	fx, _, _ := recordFixture(t)
	rev, err := dns.ReverseAddr(testAddr)
	if err != nil {
		t.Fatal(err)
	}
	// An answer that arrived and carries no signature: it is there to judge, and it fails.
	unsigned := map[uint16]dns.RR{
		dns.TypePTR:  &dns.PTR{Hdr: hdr(rev, dns.TypePTR), Ptr: agentFQDN},
		dns.TypeAAAA: &dns.AAAA{Hdr: hdr(agentFQDN, dns.TypeAAAA), AAAA: netip.MustParseAddr(testAddr).AsSlice()},
	}
	type leg struct {
		name   string
		qtype  uint16
		prefix string // how the proof's error names the leg
	}
	legs := []leg{{rev, dns.TypePTR, "PTR: "}, {agentFQDN, dns.TypeAAAA, "AAAA: "}}
	cases := []struct {
		class  string
		answer func(l leg) func() (*dns.Msg, error)
		want   string
	}{
		{"read timeout", func(leg) func() (*dns.Msg, error) { return lookupErr(errReadTimeout) }, RecordUnchecked},
		{"caller deadline", func(leg) func() (*dns.Msg, error) { return lookupErr(context.DeadlineExceeded) }, RecordUnchecked},
		{"network unreachable", func(leg) func() (*dns.Msg, error) { return lookupErr(errUnreachable) }, RecordUnchecked},
		{"connection refused", func(leg) func() (*dns.Msg, error) { return lookupErr(errRefusedConn) }, RecordUnchecked},
		{"resolver not found", func(leg) func() (*dns.Msg, error) { return lookupErr(errNoServer) }, RecordUnchecked},
		{"timeout wrapped twice", func(leg) func() (*dns.Msg, error) {
			return lookupErr(fmt.Errorf("exchange with 192.0.2.53: %w", fmt.Errorf("attempt 2: %w", errReadTimeout)))
		}, RecordUnchecked},
		{"joined errors", func(leg) func() (*dns.Msg, error) {
			return lookupErr(errors.Join(errUnreachable, errReadTimeout))
		}, RecordUnchecked},
		{"no response", func(leg) func() (*dns.Msg, error) {
			return func() (*dns.Msg, error) { return nil, nil }
		}, RecordUnchecked},
		{"SERVFAIL", func(leg) func() (*dns.Msg, error) { return rcodeMsg(dns.RcodeServerFailure) }, RecordUnchecked},
		{"REFUSED", func(leg) func() (*dns.Msg, error) { return rcodeMsg(dns.RcodeRefused) }, RecordUnchecked},
		{"FORMERR", func(leg) func() (*dns.Msg, error) { return rcodeMsg(dns.RcodeFormatError) }, RecordUnchecked},
		{"NOTIMP", func(leg) func() (*dns.Msg, error) { return rcodeMsg(dns.RcodeNotImplemented) }, RecordUnchecked},
		{"NXDOMAIN", func(leg) func() (*dns.Msg, error) { return rcodeMsg(dns.RcodeNameError) }, RecordFailed},
		{"NODATA", func(leg) func() (*dns.Msg, error) { return rcodeMsg(dns.RcodeSuccess) }, RecordFailed},
		{"unsigned answer", func(l leg) func() (*dns.Msg, error) {
			return rcodeMsg(dns.RcodeSuccess, unsigned[l.qtype])
		}, RecordFailed},
	}
	for _, target := range []string{testAddr, trimDot(agentFQDN)} {
		for _, l := range legs {
			for _, c := range cases {
				t.Run(fmt.Sprintf("%s/%s/%s", target, dns.TypeToString[l.qtype], c.class), func(t *testing.T) {
					res := newScriptedResolver(fx.h.res)
					res.on(l.name, l.qtype, c.answer(l))
					fx.opts.Resolver = res
					rec := read(t, fx, target)
					if res.hits[rkey(l.name, l.qtype)] == 0 {
						t.Fatal("the scripted lookup never ran")
					}
					if rec.Name.State != c.want || !strings.HasPrefix(rec.Name.Detail, l.prefix) {
						t.Fatalf("want %s from the %sleg, got %+v", c.want, l.prefix, rec.Name)
					}
				})
			}
		}
	}
}

func TestNameProofChainLookupsKeepTheirType(t *testing.T) {
	// A lookup on the chain of trust under a leg (a DNSKEY or a DS) is a lookup like any other:
	// when it brings nothing back, the proof is unchecked; when it arrives and fails, failed.
	fx, _, _ := recordFixture(t)
	for _, c := range []struct {
		zone   string
		qtype  uint16
		answer func() (*dns.Msg, error)
		want   string
	}{
		{"ip6.arpa.", dns.TypeDNSKEY, lookupErr(errReadTimeout), RecordUnchecked},
		{agentZone, dns.TypeDS, rcodeMsg(dns.RcodeServerFailure), RecordUnchecked},
		{agentZone, dns.TypeDNSKEY, lookupErr(fmt.Errorf("udp: %w", errUnreachable)), RecordUnchecked},
		{"ip6.arpa.", dns.TypeDNSKEY, rcodeMsg(dns.RcodeSuccess), RecordFailed},
		{agentZone, dns.TypeDS, rcodeMsg(dns.RcodeNameError), RecordFailed},
	} {
		res := newScriptedResolver(fx.h.res)
		res.on(c.zone, c.qtype, c.answer)
		fx.opts.Resolver = res
		rec := read(t, fx, testAddr)
		if res.hits[rkey(c.zone, c.qtype)] == 0 {
			t.Fatalf("%s %s: the scripted lookup never ran", dns.TypeToString[c.qtype], c.zone)
		}
		if rec.Name.State != c.want {
			t.Fatalf("%s %s: want %s, got %+v", dns.TypeToString[c.qtype], c.zone, c.want, rec.Name)
		}
	}
}

func TestNameProofFailureIsNotMadeUncheckedByAnUnrelatedTimeout(t *testing.T) {
	// The PTR carries a second RRSIG naming a signer whose DNSKEY lookup times out; the first
	// RRSIG proves the PTR all the same. Then the AAAA arrives, validates and does not hold the
	// address: a real failure, which a timeout elsewhere in the proof must not soften.
	fx, _, _ := recordFixture(t)
	ctx := context.Background()
	rev, err := dns.ReverseAddr(testAddr)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := fx.h.res.Query(ctx, rev, dns.TypePTR)
	if err != nil || len(msg.Answer) != 2 {
		t.Fatalf("fixture PTR: %v %v", msg, err)
	}
	ptr, good := msg.Answer[0], msg.Answer[1].(*dns.RRSIG)
	labels := dns.SplitDomainName(rev)
	stalled := dns.Fqdn(strings.Join(labels[len(labels)-4:], ".")) // between ip6.arpa. and the PTR
	extra := dns.Copy(good).(*dns.RRSIG)
	extra.SignerName = stalled
	fx.h.res.set(rev, dns.TypePTR, []dns.RR{ptr, extra, good})
	aaaa := &dns.AAAA{Hdr: hdr(agentFQDN, dns.TypeAAAA), AAAA: netip.MustParseAddr("2001:db8::9").AsSlice()}
	fx.h.res.set(agentFQDN, dns.TypeAAAA, signed(t, fx, aaaa))

	res := newScriptedResolver(fx.h.res)
	res.on(stalled, dns.TypeDNSKEY, lookupErr(errReadTimeout))
	fx.opts.Resolver = res
	rec := read(t, fx, testAddr)
	if res.hits[rkey(stalled, dns.TypeDNSKEY)] == 0 {
		t.Fatal("the stalled signer's DNSKEY was never asked for, so the test proves nothing")
	}
	if rec.Name.State != RecordFailed || !strings.Contains(rec.Name.Detail, "forward-confirm") {
		t.Fatalf("%+v", rec.Name)
	}
}

func TestStateOfReadsTheTypeThroughAnyWrapping(t *testing.T) {
	fe := &fetchError{err: errReadTimeout}
	for _, c := range []struct {
		name string
		err  error
		want string
	}{
		{"bare", fe, RecordUnchecked},
		{"wrapped once", fmt.Errorf("PTR: %w", fe), RecordUnchecked},
		{"wrapped down a chain", fmt.Errorf("AAAA: %w", fmt.Errorf("dnssec: fetching DS x: %w", fe)), RecordUnchecked},
		{"joined", errors.Join(errors.New("dnssec: no RRSIG verified"), fe), RecordUnchecked},
		// %v keeps the words and drops the type, which is why the proof path wraps with %w.
		{"worded with %v", fmt.Errorf("PTR: %v", fe), RecordFailed},
		// A transport error that never passed through the transport resolver is not a fetchError.
		{"raw timeout", errReadTimeout, RecordFailed},
		{"answer that did not prove out", errors.New("dnssec: PTR x is UNSIGNED"), RecordFailed},
		{"nil", nil, RecordValidated},
	} {
		if got := stateOf(c.err); got != c.want {
			t.Errorf("%s: want %s, got %s", c.name, c.want, got)
		}
	}
}

// sigBySigner is a copy of sig naming another signer zone, over the same owner and labels.
func sigBySigner(sig *dns.RRSIG, signer string) *dns.RRSIG {
	c := dns.Copy(sig).(*dns.RRSIG)
	c.SignerName = signer
	return c
}

// chainOrderFixture is a PTR whose chain of trust breaks two ways at once: one signer's DNSKEY
// lookup times out (stalled), the other's arrives empty (judged). How the chains attach to the
// PTR, directly or through a DS, is up to the test.
type chainOrderFixture struct {
	fx       agentFixture
	rev      string
	ptr      dns.RR
	good     *dns.RRSIG
	stalled  string // its DNSKEY lookup times out
	judged   string // its DNSKEY arrives with no key in it
	deepZone string // a zone below both, for the DS case
}

func newChainOrderFixture(t *testing.T) chainOrderFixture {
	t.Helper()
	fx, _, _ := recordFixture(t)
	rev, err := dns.ReverseAddr(testAddr)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := fx.h.res.Query(context.Background(), rev, dns.TypePTR)
	if err != nil || len(msg.Answer) != 2 {
		t.Fatalf("fixture PTR: %v %v", msg, err)
	}
	labels := dns.SplitDomainName(rev)
	tail := func(n int) string { return dns.Fqdn(strings.Join(labels[len(labels)-n:], ".")) }
	return chainOrderFixture{fx: fx, rev: rev, ptr: msg.Answer[0], good: msg.Answer[1].(*dns.RRSIG),
		stalled: tail(3), judged: tail(1), deepZone: tail(4)}
}

// resolver scripts the two broken signers' DNSKEY lookups; judgedOnly makes both judged.
func (c chainOrderFixture) resolver(judgedOnly bool) *scriptedResolver {
	res := newScriptedResolver(c.fx.h.res)
	if judgedOnly {
		res.on(c.stalled, dns.TypeDNSKEY, rcodeMsg(dns.RcodeSuccess))
	} else {
		res.on(c.stalled, dns.TypeDNSKEY, lookupErr(errReadTimeout))
	}
	res.on(c.judged, dns.TypeDNSKEY, rcodeMsg(dns.RcodeSuccess))
	return res
}

func (c chainOrderFixture) nameState(t *testing.T, res *scriptedResolver) string {
	t.Helper()
	c.fx.opts.Resolver = res
	rec := read(t, c.fx, testAddr)
	for _, z := range []string{c.stalled, c.judged} {
		if res.hits[rkey(z, dns.TypeDNSKEY)] == 0 {
			t.Fatalf("the DNSKEY of %s was never asked for, so the order was not exercised", z)
		}
	}
	return rec.Name.State
}

func TestNameProofSignatureOrderDoesNotDecideTheStateDNSKEY(t *testing.T) {
	// The PTR carries two signatures and neither chain completes: one because its signer's
	// DNSKEY timed out, one because its signer's DNSKEY arrived empty. The timed-out chain
	// might have proved the PTR, so in either order the proof is unchecked, never failed.
	c := newChainOrderFixture(t)
	sigStalled, sigJudged := sigBySigner(c.good, c.stalled), sigBySigner(c.good, c.judged)
	for name, sigs := range map[string][]dns.RR{
		"stalled first": {c.ptr, sigStalled, sigJudged},
		"judged first":  {c.ptr, sigJudged, sigStalled},
	} {
		for _, judgedOnly := range []bool{false, true} {
			res := c.resolver(judgedOnly)
			res.on(c.rev, dns.TypePTR, rcodeMsg(dns.RcodeSuccess, sigs...))
			want := RecordUnchecked
			if judgedOnly {
				want = RecordFailed // every chain was judged, and none proved the PTR
			}
			if got := c.nameState(t, res); got != want {
				t.Errorf("%s (judged only %v): want %s, got %s", name, judgedOnly, want, got)
			}
		}
	}
}

func TestNameProofSignatureOrderDoesNotDecideTheStateDS(t *testing.T) {
	// The PTR is signed by a deeper zone whose DNSKEY arrives, and whose DS carries two
	// signatures from two ancestors: one ancestor's DNSKEY times out, the other's arrives
	// empty. The DS might still have been proven, so in either order the proof is unchecked.
	c := newChainOrderFixture(t)
	keys, err := c.fx.h.res.Query(context.Background(), "ip6.arpa.", dns.TypeDNSKEY)
	if err != nil {
		t.Fatal(err)
	}
	var key *dns.DNSKEY
	for _, rr := range keys.Answer {
		if k, ok := rr.(*dns.DNSKEY); ok {
			key = dns.Copy(k).(*dns.DNSKEY)
			break
		}
	}
	if key == nil {
		t.Fatal("fixture: no ip6.arpa. DNSKEY")
	}
	key.Hdr.Name = c.deepZone
	ds := key.ToDS(dns.SHA256)
	ds.Hdr = hdr(c.deepZone, dns.TypeDS)
	dsSig := func(signer string) *dns.RRSIG {
		return &dns.RRSIG{Hdr: hdr(c.deepZone, dns.TypeRRSIG), TypeCovered: dns.TypeDS, Algorithm: key.Algorithm,
			Labels: uint8(dns.CountLabel(c.deepZone)), OrigTtl: 3600, KeyTag: 1, SignerName: signer,
			Expiration: uint32(c.fx.h.now.Add(time.Hour).Unix()), Inception: uint32(c.fx.h.now.Add(-time.Hour).Unix()),
			Signature: "AAAA"}
	}
	for name, dsRRs := range map[string][]dns.RR{
		"stalled first": {ds, dsSig(c.stalled), dsSig(c.judged)},
		"judged first":  {ds, dsSig(c.judged), dsSig(c.stalled)},
	} {
		for _, judgedOnly := range []bool{false, true} {
			res := c.resolver(judgedOnly)
			res.on(c.rev, dns.TypePTR, rcodeMsg(dns.RcodeSuccess, c.ptr, sigBySigner(c.good, c.deepZone)))
			res.on(c.deepZone, dns.TypeDNSKEY, rcodeMsg(dns.RcodeSuccess, key))
			res.on(c.deepZone, dns.TypeDS, rcodeMsg(dns.RcodeSuccess, dsRRs...))
			want := RecordUnchecked
			if judgedOnly {
				want = RecordFailed
			}
			got := c.nameState(t, res)
			if res.hits[rkey(c.deepZone, dns.TypeDS)] == 0 {
				t.Fatal("the deep zone's DS was never asked for, so the DS path was not exercised")
			}
			if got != want {
				t.Errorf("%s (judged only %v): want %s, got %s", name, judgedOnly, want, got)
			}
		}
	}
}

func TestKeepChainErrPrefersALookupThatBroughtNothing(t *testing.T) {
	fetched := fmt.Errorf("dnssec: fetching DNSKEY x: %w", &fetchError{err: errReadTimeout})
	judged := errors.New("dnssec: zone y has no DNSKEY")
	judged2 := errors.New("dnssec: zone z has no DNSKEY")
	for _, c := range []struct {
		name       string
		errs       []error
		wantFetch  bool
		wantJudged error
	}{
		{"fetch then judged", []error{fetched, judged}, true, nil},
		{"judged then fetch", []error{judged, fetched}, true, nil},
		{"judged then judged keeps the first", []error{judged, judged2}, false, judged},
	} {
		var kept error
		for _, e := range c.errs {
			kept = keepChainErr(kept, e)
		}
		if isFetchError(kept) != c.wantFetch || (c.wantJudged != nil && kept != c.wantJudged) {
			t.Errorf("%s: kept %v", c.name, kept)
		}
	}
}
