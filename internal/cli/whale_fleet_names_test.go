// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/whisper-sec/whisper-cli/internal/fleetdns"
	"github.com/whisper-sec/whisper-cli/internal/wgtun"
)

// A member's CLI answers fleet names from the peer rows it already
// reads, and reports each domain's OS route in whale status.

func peerRead() []map[string]any {
	return []map[string]any{
		{"kind": "whale-peers", "item": map[string]any{
			"self": true, "address": "2a04:2a01:8000::1", "state": "ok",
			"fleet_domains": []any{"acme.internal", "old.internal"}, "member_label": "me",
		}},
		{"kind": "whale-peers", "item": map[string]any{
			"address": "2a04:2a01:8000::a1", "name": "DB 01", "member_label": "db-01",
		}},
		{"kind": "whale-peers", "item": map[string]any{
			"address": "2a04:2a01:8000::b2", "name": "no label row",
		}},
	}
}

func TestTheSnapshotComesFromTheHeaderAndTheRows(t *testing.T) {
	s := fleetSnapshotFromRows(peerRead())
	if got := s.Domains(); len(got) != 2 || got[0] != "acme.internal" {
		t.Fatalf("domains: %v", got)
	}
	if s.Hosts() != 2 {
		t.Fatalf("this node and db-01: %v", s.Labels())
	}
	if m, _, a := s.Lookup("db-01.acme.internal"); m != fleetdns.Host || a.String() != "2a04:2a01:8000::a1" {
		t.Fatalf("db-01: %v %v", m, a)
	}
	if m, _, a := s.Lookup("me.old.internal"); m != fleetdns.Host || a.String() != "2a04:2a01:8000::1" {
		t.Fatalf("a node resolves its own name: %v %v", m, a)
	}
}

func TestTwoRowsClaimingOneLabelAnswerNeither(t *testing.T) {
	rows := peerRead()
	rows = append(rows, map[string]any{"item": map[string]any{"address": "2a04:2a01:8000::c3", "member_label": "DB-01"}})
	if m, _, _ := fleetSnapshotFromRows(rows).Lookup("db-01.acme.internal"); m != fleetdns.Absent {
		t.Fatalf("an ambiguous label must not be answered: %v", m)
	}
}

func TestMalformedRowsNameNothing(t *testing.T) {
	rows := []map[string]any{
		{"item": map[string]any{"self": true, "fleet_domains": "acme.internal, ,bad label.internal"}},
		{"item": map[string]any{"address": "not-an-ip", "member_label": "x"}},
		{"item": map[string]any{"address": "192.0.2.1", "member_label": "v4"}},
		{"item": map[string]any{"address": 42, "member_label": "n"}},
	}
	s := fleetSnapshotFromRows(rows)
	if d := s.Domains(); len(d) != 1 || d[0] != "acme.internal" {
		t.Fatalf("domains: %v", d)
	}
	if s.Hosts() != 0 {
		t.Fatalf("no row here names a usable host: %v", s.Labels())
	}
}

func TestARowSetWithNoFleetDomainNamesNothing(t *testing.T) {
	rows := []map[string]any{{"item": map[string]any{"self": true, "state": "ok"}}}
	if len(fleetSnapshotFromRows(rows).Domains()) != 0 {
		t.Fatal("no fleet_domains, no fleet names")
	}
}

// No test changes the resolver settings of the machine it runs on, or binds its fleet-name address.
func init() {
	testMainMachine = append(testMainMachine, func(string) {
		whaleFleetNames.clear = func() {}
		whaleFleetNames.install = func([]string) []fleetdns.Decision { return nil }
		whaleFleetNames.listen = func(_ string, names *fleetdns.Store) (*fleetdns.Server, error) {
			return fleetdns.Listen("127.0.0.1:0", names)
		}
	})
}

type fakeFleetPlatform struct {
	installs  [][]string
	clears    int
	listens   int
	listenErr error
}

func (p *fakeFleetPlatform) runtime() *fleetRuntime {
	return &fleetRuntime{
		clear: func() { p.clears++ },
		install: func(domains []string) []fleetdns.Decision {
			p.installs = append(p.installs, domains)
			var out []fleetdns.Decision
			for _, d := range domains {
				out = append(out, fleetdns.Decision{Domain: d, State: fleetdns.StateConflict,
					Note: "names: " + d + " is already used on this host (search domain " + d + ")"})
			}
			return out
		},
		listen: func(addr string, names *fleetdns.Store) (*fleetdns.Server, error) {
			p.listens++
			if p.listenErr != nil {
				return nil, p.listenErr
			}
			return fleetdns.Listen("127.0.0.1:0", names)
		},
	}
}

func TestTheRuntimeListensOnceAndReDecidesRoutesOnlyWhenTheDomainsChange(t *testing.T) {
	p := &fakeFleetPlatform{}
	f := p.runtime()
	defer func() {
		if f.srv != nil {
			f.srv.Close()
		}
	}()
	f.apply(fleetSnapshotFromRows(peerRead()))
	f.apply(fleetSnapshotFromRows(peerRead()))
	if p.listens != 1 || len(p.installs) != 1 {
		t.Fatalf("one listener and one route decision for an unchanged set: listens=%d installs=%v", p.listens, p.installs)
	}
	// The listener answers what the store holds, from the same snapshot the proxy reads.
	c := &dns.Client{Net: "udp"}
	q := new(dns.Msg)
	q.SetQuestion("db-01.acme.internal.", dns.TypeAAAA)
	r, _, err := c.Exchange(q, f.srv.Addr())
	if err != nil || len(r.Answer) != 1 {
		t.Fatalf("the listener must answer the member: %v %v", r, err)
	}
	// A rename that ends: one domain left, routes re-decided.
	rows := peerRead()
	rows[0]["item"].(map[string]any)["fleet_domains"] = []any{"acme.internal"}
	f.apply(fleetSnapshotFromRows(rows))
	if len(p.installs) != 2 || len(p.installs[1]) != 1 {
		t.Fatalf("a changed set re-decides: %v", p.installs)
	}
	// The fleet turns names off: the empty set is applied so our stale routes can go.
	f.apply(fleetSnapshotFromRows([]map[string]any{{"item": map[string]any{"self": true}}}))
	if len(p.installs) != 3 || len(p.installs[2]) != 0 {
		t.Fatalf("an emptied set is applied once: %v", p.installs)
	}
	if m, _, _ := f.store.Load().Lookup("db-01.acme.internal"); m != fleetdns.NotOurs {
		t.Fatal("names are withdrawn with the domains")
	}
}

// A read can succeed and still say that this box has no row for the node. That names no fleet domain, and it is
// not a fleet of none: taken as one, the routes would go and the fleet's names would reach the host's own resolver.
func TestANodeMissingFromTheRosterKeepsItsFleetNamesAndRoutes(t *testing.T) {
	whaleTestIsolation(t)
	p := &fakeFleetPlatform{}
	f, before := p.runtime(), whaleFleetNames
	whaleFleetNames = f
	defer func() {
		whaleFleetNames = before
		if f.srv != nil {
			f.srv.Close()
		}
	}()
	rows := peerRead()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		var out [][]any
		for _, r := range rows {
			out = append(out, []any{r["kind"], r["item"]})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "status": 200,
			"result": map[string]any{"columns": []string{"kind", "item"}, "rows": out}})
	}))
	defer srv.Close()
	g.key, g.controlURL = "whisper_live_test", srv.URL+"/api/query"
	source := whalePeerSource()
	if _, err := source(context.Background()); err != nil || len(p.installs) != 1 {
		t.Fatalf("CONTROL: the good read installs the routes: %v %v", err, p.installs)
	}

	for _, state := range []string{"not_in_roster", "roster_unavailable", "unknown_node"} {
		rows = []map[string]any{{"kind": "whale-peers", "item": map[string]any{"self": true, "state": state}}}
		if _, err := source(context.Background()); err == nil {
			t.Fatalf("%s was read as an answer", state)
		}
		if len(p.installs) != 1 || p.clears != 0 {
			t.Fatalf("%s changed the routes: installs=%v clears=%d", state, p.installs, p.clears)
		}
		if m, _, _ := f.store.Load().Lookup("db-01.acme.internal"); m != fleetdns.Host {
			t.Fatalf("%s withdrew the names", state)
		}
	}

	rows = []map[string]any{{"kind": "whale-peers", "item": map[string]any{"self": true, "state": "ok"}}}
	if _, err := source(context.Background()); err != nil || len(p.installs) != 2 || len(p.installs[1]) != 0 {
		t.Fatalf("CONTROL: a good read that names no fleet removes them: %v %v", err, p.installs)
	}
}

var noFleetRead = []map[string]any{{"item": map[string]any{"self": true}}}

// The node may have left its fleet while no process ran, so the first read that names none clears
// what an earlier process installed. Once: the read comes back every minute.
func TestTheFirstReadThatNamesNoFleetClearsAnEarlierProcesssRoutesOnce(t *testing.T) {
	p := &fakeFleetPlatform{}
	f := p.runtime()
	for i := 0; i < 3; i++ {
		f.apply(fleetSnapshotFromRows(noFleetRead))
	}
	if p.clears != 1 || p.listens != 0 || len(p.installs) != 0 {
		t.Fatalf("one clear, no listener, no route: clears=%d listens=%d installs=%v", p.clears, p.listens, p.installs)
	}
	if f.state() != nil {
		t.Fatal("no fleet, no names block")
	}
}

// Without the listener a route would send the fleet's names to whatever holds that address.
func TestNoRouteIsInstalledUntilTheListenerIsBound(t *testing.T) {
	p := &fakeFleetPlatform{listenErr: errors.New("address in use")}
	f := p.runtime()
	defer func() {
		if f.srv != nil {
			f.srv.Close()
		}
	}()
	f.apply(fleetSnapshotFromRows(peerRead()))
	if len(p.installs) != 0 {
		t.Fatalf("a route was installed with no listener behind it: %v", p.installs)
	}
	p.listenErr = nil
	f.apply(fleetSnapshotFromRows(peerRead()))
	if p.listens != 2 || len(p.installs) != 1 || p.clears != 0 {
		t.Fatalf("the next read binds, then installs: listens=%d installs=%v clears=%d", p.listens, p.installs, p.clears)
	}
	for _, r := range f.state().Routes {
		if strings.Contains(r.Note, "could not bind") {
			t.Fatalf("a bind failure that is over is still reported: %q", r.Note)
		}
	}
}

// A process that never bound leaves the routes to the one that did: it clears, and the clear asks.
func TestAProcessThatNeverBoundDoesNotRemoveAnothersRoutesOnLeaving(t *testing.T) {
	p := &fakeFleetPlatform{listenErr: errors.New("address in use")}
	f := p.runtime()
	f.apply(fleetSnapshotFromRows(peerRead()))
	f.apply(fleetSnapshotFromRows(noFleetRead))
	if len(p.installs) != 0 || p.clears != 1 {
		t.Fatalf("installs=%v clears=%d", p.installs, p.clears)
	}
	if f.state() != nil {
		t.Fatalf("left the fleet, nothing to report: %+v", f.state())
	}
}

func TestAListenerThatCannotBindIsReportedNotFatal(t *testing.T) {
	p := &fakeFleetPlatform{listenErr: errors.New("address in use")}
	f := p.runtime()
	f.apply(fleetSnapshotFromRows(peerRead()))
	st := f.state()
	if st == nil || st.Listen != "" {
		t.Fatalf("no listener, but a names block: %+v", st)
	}
	found := false
	for _, r := range st.Routes {
		if strings.Contains(r.Note, "address in use") && strings.Contains(r.Note, "whisper proxy") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the bind failure must reach status: %+v", st.Routes)
	}
}

func TestWhaleStatusSaysTheConflictInTheAdrsWords(t *testing.T) {
	cell, notes := whaleNamesCell(&wgtun.PathNamesRecord{
		Domains: []string{"acme.internal"},
		Hosts:   1,
		Routes: []wgtun.PathNameRouteRec{
			{Domain: "acme.internal", State: "conflict", Note: "names: acme.internal is already used on this host (search domain acme.internal); no route was installed and the existing one is untouched"},
		},
	})
	if cell != "acme.internal (1 host, members only)" {
		t.Fatalf("cell: %q", cell)
	}
	if len(notes) != 1 || !strings.HasPrefix(notes[0], "names: acme.internal is already used on this host") {
		t.Fatalf("notes: %v", notes)
	}
	if c, n := whaleNamesCell(nil); c != "" || n != nil {
		t.Fatal("no names block, nothing rendered")
	}
	if _, n := whaleNamesCell(&wgtun.PathNamesRecord{Domains: []string{"a.internal"},
		Routes: []wgtun.PathNameRouteRec{{Domain: "a.internal", State: "routed"}}}); len(n) != 0 {
		t.Fatal("a routed domain needs no note")
	}
}
