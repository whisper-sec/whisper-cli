// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package trustverify

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// A key lookup that brings nothing back while an absence is being proven leaves the record
// unchecked, in any order of the denial's records or signatures; a denial that arrived and did
// not verify is failed.

// stalledZone encloses the agent zone, and its DNSKEY lookup is scripted to time out.
const stalledZone = "example."

// denialPairs parts a signed denial chain into its records, each with its RRSIG beside it.
func denialPairs(chain []dns.RR) [][]dns.RR {
	var out [][]dns.RR
	for i := 0; i+1 < len(chain); i += 2 {
		out = append(out, []dns.RR{chain[i], chain[i+1]})
	}
	return out
}

func joinPairs(pairs ...[]dns.RR) []dns.RR {
	var out []dns.RR
	for _, p := range pairs {
		out = append(out, p...)
	}
	return out
}

// brokenSig is pair with a signature that names the right key and does not verify.
func brokenSig(pair []dns.RR) []dns.RR {
	sig := dns.Copy(pair[1]).(*dns.RRSIG)
	sig.OrigTtl++ // the signature covers this field
	return []dns.RR{pair[0], sig}
}

func stalledSig(pair []dns.RR) []dns.RR {
	return []dns.RR{pair[0], sigBySigner(pair[1].(*dns.RRSIG), stalledZone)}
}

func reversed(pairs [][]dns.RR) [][]dns.RR {
	out := make([][]dns.RR, 0, len(pairs))
	for i := len(pairs) - 1; i >= 0; i-- {
		out = append(out, pairs[i])
	}
	return out
}

func TestDenialStateFollowsAKeyLookupThatTimedOut(t *testing.T) {
	chains := map[string]func(*testing.T, agentFixture) []dns.RR{
		"NSEC":  func(t *testing.T, fx agentFixture) []dns.RR { return nsecChain(t, fx, zoneNames()) },
		"NSEC3": func(t *testing.T, fx agentFixture) []dns.RR { return nsec3Chain(t, fx, zoneNames(), 0, 0) },
	}
	// each maps every pair of the chain; i is the pair's place in it.
	each := func(f func(i int, pair []dns.RR) []dns.RR) func([][]dns.RR) [][]dns.RR {
		return func(in [][]dns.RR) [][]dns.RR {
			var out [][]dns.RR
			for i, p := range in {
				out = append(out, f(i, p))
			}
			return out
		}
	}
	cases := []struct {
		name    string
		mut     func([][]dns.RR) [][]dns.RR
		want    string
		stalled bool // the timed-out lookup must have happened
	}{
		{"every record verifies", each(func(_ int, p []dns.RR) []dns.RR { return p }), RecordAbsent, false},
		{"every key lookup timed out", each(func(_ int, p []dns.RR) []dns.RR { return stalledSig(p) }),
			RecordUnchecked, true},
		{"no signature verifies", each(func(_ int, p []dns.RR) []dns.RR { return brokenSig(p) }), RecordFailed, false},
		{"one lookup timed out, the rest do not verify", each(func(i int, p []dns.RR) []dns.RR {
			if i == 0 {
				return stalledSig(p)
			}
			return brokenSig(p)
		}), RecordUnchecked, true},
		{"one record verifies and proves nothing alone, the rest timed out",
			each(func(i int, p []dns.RR) []dns.RR {
				if i == 0 {
					return p
				}
				return stalledSig(p)
			}), RecordUnchecked, true},
		{"one record, two signatures: timed out, then broken", each(func(_ int, p []dns.RR) []dns.RR {
			return []dns.RR{p[0], stalledSig(p)[1], brokenSig(p)[1]}
		}), RecordUnchecked, true},
		{"one record, two signatures: broken, then timed out", each(func(_ int, p []dns.RR) []dns.RR {
			return []dns.RR{p[0], brokenSig(p)[1], stalledSig(p)[1]}
		}), RecordUnchecked, true},
		{"a timed-out signature beside a good one", each(func(_ int, p []dns.RR) []dns.RR {
			return []dns.RR{p[0], stalledSig(p)[1], p[1]}
		}), RecordAbsent, true},
	}
	for kind, chain := range chains {
		for _, c := range cases {
			for _, order := range []string{"in order", "reversed"} {
				t.Run(kind+"/"+c.name+"/"+order, func(t *testing.T) {
					fx, _, smimea := recordFixture(t)
					pairs := c.mut(denialPairs(chain(t, fx)))
					if order == "reversed" {
						pairs = reversed(pairs)
					}
					fx.h.res.setMsg(smimea, dns.TypeSMIMEA, dns.RcodeNameError, nil, joinPairs(pairs...))
					res := newScriptedResolver(fx.h.res)
					res.on(stalledZone, dns.TypeDNSKEY, lookupErr(errReadTimeout))
					fx.opts.Resolver = res
					got := recordOf(read(t, fx, testAddr), "smime")
					if got.State != c.want {
						t.Fatalf("want %s, got %+v", c.want, got)
					}
					if hit := res.hits[rkey(stalledZone, dns.TypeDNSKEY)] > 0; hit != c.stalled {
						t.Fatalf("the timed-out lookup happened: %v, want %v", hit, c.stalled)
					}
					if c.want == RecordUnchecked && !strings.Contains(got.Detail, "fetching DNSKEY "+stalledZone) {
						t.Fatalf("the detail does not name the lookup: %q", got.Detail)
					}
				})
			}
		}
	}
}

// A denial judged on what arrived stays failed: an answer with nothing signed in it, and a chain
// whose own records do not cover the name.
func TestDenialThatArrivedAndProvesNothingIsFailed(t *testing.T) {
	fx, _, smimea := recordFixture(t)
	for name, ns := range map[string][]dns.RR{
		"no denial at all": signed(t, fx, zoneSOA(300)),
		"covers nothing": signed(t, fx, &dns.NSEC{Hdr: hdr("aa."+agentZone, dns.TypeNSEC),
			NextDomain: "ab." + agentZone, TypeBitMap: []uint16{dns.TypeA, dns.TypeNSEC}}),
	} {
		fx.h.res.setMsg(smimea, dns.TypeSMIMEA, dns.RcodeNameError, nil, ns)
		if got := recordOf(read(t, fx, testAddr), "smime"); got.State != RecordFailed {
			t.Errorf("%s: want failed, got %+v", name, got)
		}
	}
}
