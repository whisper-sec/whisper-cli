// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package fleetdns

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
)

// route.go decides, for each fleet domain, whether this host gets an OS split-DNS route for it,
// and why not when it does not. The decision is pure: each platform file gathers the Evidence
// (its resolver files, its policy rules, its search list) and applies the result, so the rule
// itself is table-tested on every OS.
//
// Two rules, both from the ADR, and both about never taking something that is not ours:
//
//  1. If <fleet>.internal is already in use on this host (a search domain, or a per-domain route
//     somebody else created for it, for a name under it, or for internal. itself), the host still
//     enrols, but no route is installed for that domain, and status says so. A company's own
//     <project>.internal cannot be known in advance; shadowing it would break that company's DNS
//     on the very hosts it enrols.
//  2. The install never overwrites a route it did not create. Ours carry a marker; anything
//     without it is somebody else's.
//
// The route stays while the service is installed, so with the CLI stopped a fleet lookup fails
// locally at a loopback port nothing holds, instead of going to the host's upstream resolver. It
// goes when the node leaves the fleet, on the first read that names no fleet (a process that starts
// after the node left finds what the last one installed), and when the service is uninstalled.

// Marker is the tag every route this package creates carries (a comment in a resolver file, the
// Comment of a policy rule), and the only thing that makes a route ours to replace or remove.
const Marker = "whisper fleet names"

// ExistingRoute is one per-domain route found on the host.
type ExistingRoute struct {
	// Domain is the domain the route covers, lowercase, without a trailing dot.
	Domain string
	// Source names where it lives (a file path, a policy rule), for the status line.
	Source string
	// Ours is true only when the route carries Marker.
	Ours bool
}

// Evidence is what the host's resolver configuration says, as gathered by the platform.
type Evidence struct {
	// SearchDomains is the host's suffix search list.
	SearchDomains []string
	// Routes are the per-domain routes in force.
	Routes []ExistingRoute
	// Unread, when set, says what could not be read. Nothing is installed on evidence that could
	// not be read: a failed read is never rendered as "no conflict".
	Unread string
}

// State is the outcome for one domain.
type State string

const (
	// StateRouted means a route of ours sends the domain to the local listener.
	StateRouted State = "routed"
	// StateConflict means the domain is already in use on this host; no route was installed.
	StateConflict State = "conflict"
	// StateUnknown means the evidence could not be read, so nothing was installed.
	StateUnknown State = "unknown"
	// StateUnsupported means this platform has no per-domain route this CLI installs yet.
	StateUnsupported State = "unsupported"
	// StateNeedsAdmin means the route needs administrator rights this process does not hold.
	StateNeedsAdmin State = "needs-admin"
	// StateFailed means writing the route failed; Note carries the reason.
	StateFailed State = "failed"
)

// Decision is the verdict for one fleet domain.
type Decision struct {
	Domain string
	// Install is true when a route of ours should be written (or rewritten) for Domain.
	Install bool
	State   State
	// Note is one plain sentence for `whale status`, empty when routed.
	Note string
}

// Decide applies the two rules to every domain.
func Decide(domains []string, ev Evidence) []Decision {
	out := make([]Decision, 0, len(domains))
	for _, raw := range domains {
		c, ok := CanonicalDomain(raw)
		if !ok {
			continue
		}
		d := strings.TrimSuffix(c, ".")
		if ev.Unread != "" {
			out = append(out, Decision{Domain: d, State: StateUnknown,
				Note: "names: could not read this host's resolver settings (" + ev.Unread + "), so no route was installed"})
			continue
		}
		if why := conflict(d, ev); why != "" {
			out = append(out, Decision{Domain: d, State: StateConflict,
				Note: "names: " + d + " is already used on this host (" + why + "); no route was installed and the existing one is untouched"})
			continue
		}
		out = append(out, Decision{Domain: d, Install: true, State: StateRouted})
	}
	return out
}

// conflict names what already uses d on this host, or returns "".
func conflict(d string, ev Evidence) string {
	for _, s := range ev.SearchDomains {
		s = norm(s)
		if s == d || strings.HasSuffix(s, "."+d) {
			return "search domain " + s
		}
	}
	for _, r := range ev.Routes {
		if r.Ours {
			continue
		}
		rd := norm(r.Domain)
		if rd == "" {
			continue
		}
		if rd == d || rd == TLD || strings.HasSuffix(rd, "."+d) {
			src := r.Source
			if src == "" {
				src = "a route for " + rd
			}
			return src
		}
	}
	return ""
}

// Stale lists our own routes for domains that no longer answer, which the platform removes. Only
// routes carrying Marker are ever listed.
func Stale(domains []string, ev Evidence) []ExistingRoute {
	want := map[string]bool{}
	for _, raw := range domains {
		if c, ok := CanonicalDomain(raw); ok {
			want[strings.TrimSuffix(c, ".")] = true
		}
	}
	var out []ExistingRoute
	for _, r := range ev.Routes {
		if r.Ours && !want[norm(r.Domain)] {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

// removeOurs removes every route of ours in ev, and names the domains it removed. It is the shared
// half of each platform's Remove, so the rule is table-tested on every OS:
//
//   - evidence that could not be read removes nothing and is an error, never "there was none";
//   - while another process still answers on the listener's address the routes are in use, so they
//     are kept and the error says so. inUse is asked only when there is a route to remove;
//   - one route that cannot be removed does not stop the others.
func removeOurs(ev Evidence, inUse func() bool, remove func(domain string) error) ([]string, error) {
	if ev.Unread != "" {
		return nil, errors.New("could not read " + ev.Unread)
	}
	ours := Stale(nil, ev)
	if len(ours) == 0 {
		return nil, nil
	}
	if inUse != nil && inUse() {
		names := make([]string, 0, len(ours))
		for _, r := range ours {
			names = append(names, r.Domain)
		}
		return nil, fmt.Errorf("kept the name route for %s: %w", strings.Join(names, ", "), ErrListenerInUse)
	}
	var removed []string
	var errs []error
	for _, r := range ours {
		if err := remove(r.Domain); err != nil {
			errs = append(errs, fmt.Errorf("the name route for %s could not be removed: %w", r.Domain, err))
			continue
		}
		removed = append(removed, r.Domain)
	}
	return removed, errors.Join(errs...)
}

// ErrListenerInUse is why a route of ours is kept: something still answers where it points.
var ErrListenerInUse = errors.New("another process still answers on " + ListenAddr)

// ListenerInUse reports whether something else holds the listener's address. This process must not
// hold it itself. Whatever stops a bind counts as in use: a route is removed only when nothing can
// be answering behind it.
func ListenerInUse() bool { return addrInUse(ListenAddr) }

func addrInUse(addr string) bool {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return true
	}
	defer func() { _ = pc.Close() }()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return true
	}
	_ = ln.Close()
	return false
}

func norm(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}
