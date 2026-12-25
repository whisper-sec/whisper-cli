// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Package fleetdns answers members-only fleet names, <host>.<fleet>.internal, on an enrolled
// member, from the peer rows the node already holds.
//
// Fleet host names say which machines a fleet has, so they live under .internal: the top-level
// name set aside for private use and never delegated in the root. An outside resolver gets the root's signed
// denial and learns nothing. Inside the fleet, a member's own CLI answers, from the peer map the
// control plane already hands it, which is filtered by the same reachability that decides who
// may dial whom. So the names a member can resolve are exactly the hosts it can reach, and no
// query for a fleet name ever leaves the host.
//
// The wire rules are strict and fixed: AA=0 and AD=0 (nothing here is authoritative in public
// or validated), TTL 60 on everything, NXDOMAIN for a host that does not exist or that this
// member may not reach, no NSEC ever (a downstream cache must not learn a denial of all of
// internal. from us), an SOA owned by the fleet's own domain on every negative so RFC 2308
// caching is bounded to that fleet and 60 s, and no A record ever (the tunnel is IPv6-only).
package fleetdns

import (
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/miekg/dns"
)

// TTL is the TTL of every answer, positive or negative.
const TTL = 60

// TLD is the private-use top-level name fleet domains sit under.
const TLD = "internal"

// Snapshot is one consistent view of the fleet's names: the domains that answer (current first,
// two during a rename overlap) and the host labels this member may resolve.
type Snapshot struct {
	domains []string              // canonical, lowercase, with the trailing root dot
	hosts   map[string]netip.Addr // lowercase label -> /128
}

// NewSnapshot builds a snapshot. Domains are read liberally (case, a missing trailing dot, a bare
// label meaning <label>.internal) and anything that is not exactly <label>.internal. is dropped.
// Hosts with a label that is not one DNS label, or an address that is not IPv6, are dropped.
func NewSnapshot(domains []string, hosts map[string]netip.Addr) *Snapshot {
	s := &Snapshot{hosts: map[string]netip.Addr{}}
	seen := map[string]bool{}
	for _, d := range domains {
		if c, ok := CanonicalDomain(d); ok && !seen[c] {
			seen[c] = true
			s.domains = append(s.domains, c)
		}
	}
	for label, a := range hosts {
		l := strings.ToLower(strings.TrimSpace(label))
		a = a.Unmap()
		if !isLabel(l) || !a.Is6() {
			continue
		}
		s.hosts[l] = a
	}
	return s
}

// Domains are the domains that answer, without the trailing dot, current first.
func (s *Snapshot) Domains() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.domains))
	for _, d := range s.domains {
		out = append(out, strings.TrimSuffix(d, "."))
	}
	return out
}

// Hosts is the number of host labels this member may resolve.
func (s *Snapshot) Hosts() int {
	if s == nil {
		return 0
	}
	return len(s.hosts)
}

// Labels are the host labels, sorted, for a status line.
func (s *Snapshot) Labels() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.hosts))
	for l := range s.hosts {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

// CanonicalDomain reads a fleet domain liberally and reports it as "<label>.internal." when it is one.
func CanonicalDomain(d string) (string, bool) {
	c := strings.ToLower(strings.TrimSpace(d))
	c = strings.TrimSuffix(c, ".")
	if c == "" {
		return "", false
	}
	if !strings.HasSuffix(c, "."+TLD) {
		c = c + "." + TLD
	}
	label := strings.TrimSuffix(c, "."+TLD)
	if !isLabel(label) || label == TLD {
		return "", false
	}
	return c + ".", true
}

// Match is where a name falls against a snapshot.
type Match int

const (
	// NotOurs is a name under no fleet domain: this package has nothing to say about it.
	NotOurs Match = iota
	// Apex is a fleet domain itself, which exists and holds only its SOA.
	Apex
	// Host is <label>.<fleet>.internal for a host this member may resolve.
	Host
	// Absent is under a fleet domain but not a host this member may resolve: NXDOMAIN.
	Absent
)

// Lookup places name against the snapshot. The address is valid only for Host. zone is the fleet
// domain the name fell under (with the trailing dot), empty for NotOurs.
func (s *Snapshot) Lookup(name string) (m Match, zone string, addr netip.Addr) {
	if s == nil {
		return NotOurs, "", netip.Addr{}
	}
	n := strings.ToLower(dns.Fqdn(strings.TrimSpace(name)))
	for _, d := range s.domains {
		if n == d {
			return Apex, d, netip.Addr{}
		}
		if !strings.HasSuffix(n, "."+d) {
			continue
		}
		head := strings.TrimSuffix(n, "."+d)
		if strings.Contains(head, ".") {
			return Absent, d, netip.Addr{} // below a host: no such name
		}
		if a, ok := s.hosts[head]; ok {
			return Host, d, a
		}
		return Absent, d, netip.Addr{}
	}
	return NotOurs, "", netip.Addr{}
}

// Store holds the current snapshot. Safe for concurrent use; a reader never sees a torn update.
type Store struct {
	cur atomic.Pointer[Snapshot]
}

// Load returns the current snapshot, never nil.
func (st *Store) Load() *Snapshot {
	if s := st.cur.Load(); s != nil {
		return s
	}
	return &Snapshot{hosts: map[string]netip.Addr{}}
}

// Set replaces the snapshot.
func (st *Store) Set(s *Snapshot) {
	if s == nil {
		s = &Snapshot{hosts: map[string]netip.Addr{}}
	}
	st.cur.Store(s)
}

// Answer builds the response to req from s, or returns nil when the question is not under a fleet
// domain (the caller decides what an unrelated name gets; the local listener refuses it). A
// request with anything but exactly one IN question gets FORMERR, never a guess.
func Answer(req *dns.Msg, s *Snapshot) *dns.Msg {
	if req == nil {
		return nil
	}
	resp := new(dns.Msg)
	if req.Opcode != dns.OpcodeQuery || len(req.Question) != 1 || req.Question[0].Qclass != dns.ClassINET {
		resp.SetRcode(req, dns.RcodeFormatError)
		resp.Authoritative, resp.AuthenticatedData = false, false
		return resp
	}
	q := req.Question[0]
	m, zone, addr := s.Lookup(q.Name)
	if m == NotOurs {
		return nil
	}
	resp.SetReply(req)
	resp.Authoritative = false
	resp.AuthenticatedData = false
	resp.RecursionAvailable = true
	if o := req.IsEdns0(); o != nil {
		resp.SetEdns0(1232, false) // DO is never echoed as validated data: there is none
	}
	switch m {
	case Apex:
		if q.Qtype == dns.TypeSOA || q.Qtype == dns.TypeANY {
			resp.Answer = append(resp.Answer, soa(zone))
		} else {
			resp.Ns = append(resp.Ns, soa(zone))
		}
	case Absent:
		resp.Rcode = dns.RcodeNameError
		resp.Ns = append(resp.Ns, soa(zone))
	case Host:
		if q.Qtype == dns.TypeAAAA || q.Qtype == dns.TypeANY {
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: TTL},
				AAAA: addr.AsSlice(),
			})
		} else {
			resp.Ns = append(resp.Ns, soa(zone)) // NODATA: no A is ever synthesised, nor anything else
		}
	}
	return resp
}

// soa is the SOA a fleet negative carries: owned by the fleet domain, TTL and minimum 60.
func soa(zone string) *dns.SOA {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: TTL},
		Ns:      zone,
		Mbox:    "hostmaster.invalid.",
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  TTL,
	}
}

// isLabel reports whether s is one lowercase LDH label of 1 to 63 octets.
func isLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
