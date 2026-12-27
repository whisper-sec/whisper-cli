// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/whisper-sec/whisper-cli/internal/fleetdns"
	"github.com/whisper-sec/whisper-cli/internal/procalive"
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
		whaleFleetNames.claim = func() (*fleetdns.Claim, error) { return &fleetdns.Claim{}, nil }
		whaleFleetNames.clear = func() error { return nil }
		whaleFleetNames.last, whaleFleetNames.save, whaleFleetNames.forget = nil, nil, nil
		whaleFleetNames.stops = nil
		fleetStandingFn = func() (fleetdns.Standing, bool) { return fleetdns.Standing{}, false }
		whaleFleetNames.install = func([]string) []fleetdns.Decision { return nil }
		whaleFleetNames.listen = func(_ string, names *fleetdns.Store) (*fleetdns.Server, error) {
			return fleetdns.Listen("127.0.0.1:0", names)
		}
	})
}

type fakeFleetPlatform struct {
	t         *testing.T
	installs  [][]string
	clears    int
	clearErr  error
	claims    int
	claimErr  error
	listens   int
	listenErr error
	saves     []fleetdns.Standing
	forgets   int
	steps     []string // what touched the host, in order
}

func (p *fakeFleetPlatform) runtime() *fleetRuntime {
	return &fleetRuntime{
		claim: func() (*fleetdns.Claim, error) {
			p.claims++
			if p.claimErr != nil {
				return nil, p.claimErr
			}
			return &fleetdns.Claim{}, nil
		},
		clear:  func() error { p.clears++; p.steps = append(p.steps, "clear"); return p.clearErr },
		save:   func(s fleetdns.Standing) error { p.saves = append(p.saves, s); return nil },
		forget: func() { p.forgets++ },
		install: func(domains []string) []fleetdns.Decision {
			p.steps = append(p.steps, "install")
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
			p.steps = append(p.steps, "listen")
			if p.listenErr != nil {
				return nil, p.listenErr
			}
			srv, err := fleetdns.Listen("127.0.0.1:0", names)
			if err != nil { // the machine's, not the runtime's: said here, or the next apply reads as a second listener
				p.t.Fatalf("this machine gave the test no loopback listener: %v", err)
			}
			return srv, nil
		},
	}
}

func TestTheRuntimeListensOnceAndReDecidesRoutesOnlyWhenTheDomainsChange(t *testing.T) {
	p := &fakeFleetPlatform{t: t}
	f := p.runtime()
	defer f.end()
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
	// The fleet turns names off: the routes go, and the listener behind them.
	f.apply(fleetSnapshotFromRows(noFleetRead))
	if len(p.installs) != 2 || p.clears != 2 || f.srv != nil || f.held != nil || p.forgets != 1 {
		t.Fatalf("installs=%v clears=%d forgets=%d srv=%v", p.installs, p.clears, p.forgets, f.srv)
	}
	if m, _, _ := f.store.Load().Lookup("db-01.acme.internal"); m != fleetdns.NotOurs {
		t.Fatal("names are withdrawn with the domains")
	}
}

// A read can succeed and still say that this box has no row for the node. That names no fleet domain, and it is
// not a fleet of none: taken as one, the routes would go and the fleet's names would reach the host's own resolver.
func TestANodeMissingFromTheRosterKeepsItsFleetNamesAndRoutes(t *testing.T) {
	whaleTestIsolation(t)
	p := &fakeFleetPlatform{t: t}
	f, before := p.runtime(), whaleFleetNames
	whaleFleetNames = f
	defer func() {
		whaleFleetNames = before
		f.end()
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
	source := whalePeerSource(nil)
	if _, err := source(context.Background()); err != nil || len(p.installs) != 1 {
		t.Fatalf("CONTROL: the good read installs the routes: %v %v", err, p.installs)
	}

	for _, state := range []string{"not_in_roster", "roster_unavailable", "unknown_node"} {
		rows = []map[string]any{{"kind": "whale-peers", "item": map[string]any{"self": true, "state": state}}}
		if _, err := source(context.Background()); err == nil {
			t.Fatalf("%s was read as an answer", state)
		}
		if len(p.installs) != 1 || p.clears != 1 {
			t.Fatalf("%s changed the routes: installs=%v clears=%d", state, p.installs, p.clears)
		}
		if m, _, _ := f.store.Load().Lookup("db-01.acme.internal"); m != fleetdns.Host {
			t.Fatalf("%s withdrew the names", state)
		}
	}

	rows = []map[string]any{{"kind": "whale-peers", "item": map[string]any{"self": true, "state": "ok"}}}
	if _, err := source(context.Background()); err != nil || len(p.installs) != 1 || p.clears != 2 {
		t.Fatalf("CONTROL: a good read that names no fleet removes them: %v %v clears=%d", err, p.installs, p.clears)
	}
}

var noFleetRead = []map[string]any{{"item": map[string]any{"self": true}}}

// The node may have left its fleet while no process ran, so the first read that names none clears
// what an earlier process installed. Once: the read comes back every minute.
func TestTheFirstReadThatNamesNoFleetClearsAnEarlierProcesssRoutesOnce(t *testing.T) {
	p := &fakeFleetPlatform{t: t}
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
	p := &fakeFleetPlatform{t: t, listenErr: errors.New("address in use")}
	f := p.runtime()
	defer f.end()
	f.apply(fleetSnapshotFromRows(peerRead()))
	if len(p.installs) != 0 {
		t.Fatalf("a route was installed with no listener behind it: %v", p.installs)
	}
	p.listenErr = nil
	f.apply(fleetSnapshotFromRows(peerRead()))
	if p.listens != 2 || len(p.installs) != 1 || p.clears != 1 {
		t.Fatalf("the next read binds, then installs: listens=%d installs=%v clears=%d", p.listens, p.installs, p.clears)
	}
	for _, r := range f.state().Routes {
		if strings.Contains(r.Note, "could not bind") {
			t.Fatalf("a bind failure that is over is still reported: %q", r.Note)
		}
	}
}

// While another whisper process serves the names, this one touches nothing on the host, on the way in
// or on the way out, and says who does.
func TestAProcessThatDoesNotServeLeavesAnothersRoutesAlone(t *testing.T) {
	p := &fakeFleetPlatform{t: t, claimErr: fleetdns.ErrServed}
	f := p.runtime()
	f.begin()
	f.apply(fleetSnapshotFromRows(peerRead()))
	if st := f.state(); st == nil || len(st.Routes) != 1 || !strings.Contains(st.Routes[0].Note, "another whisper process") {
		t.Fatalf("the reason must reach status: %+v", st)
	}
	f.apply(fleetSnapshotFromRows(noFleetRead))
	if f.state() != nil {
		t.Fatalf("left the fleet, nothing to report: %+v", f.state())
	}
	f.end()
	if len(p.steps) != 0 || len(p.saves) != 0 || p.forgets != 0 {
		t.Fatalf("touched the host: %v saves=%v forgets=%d", p.steps, p.saves, p.forgets)
	}
	// The other process ends: the next start serves.
	p.claimErr = nil
	f.begin()
	defer f.end()
	f.apply(fleetSnapshotFromRows(peerRead()))
	if len(p.installs) != 1 {
		t.Fatalf("the claim came free and the names are not served: %v", p.steps)
	}
}

// What a killed process or a power cut left goes first, before a listener is even tried, whatever
// holds the listener's address: a route is only right with a listener of ours behind it.
func TestTheRoutesOfAnEarlierProcessGoFirst(t *testing.T) {
	p := &fakeFleetPlatform{t: t, listenErr: errors.New("address in use")}
	f := p.runtime()
	f.begin()
	f.apply(fleetSnapshotFromRows(peerRead()))
	if !slices.Equal(p.steps, []string{"clear", "listen"}) {
		t.Fatalf("clear, then the bind that fails, then no route: %v", p.steps)
	}
	f.end()

	// A process that stops at once still clears: begin's work is not lost to a race with the end.
	p = &fakeFleetPlatform{t: t}
	f = p.runtime()
	f.begin()
	f.end()
	if !slices.Equal(p.steps, []string{"clear"}) {
		t.Fatalf("%v", p.steps)
	}
}

func TestTheRoutesEndWithTheProcess(t *testing.T) {
	p := &fakeFleetPlatform{t: t}
	f := p.runtime()
	f.begin()
	f.apply(fleetSnapshotFromRows(peerRead()))
	srv := f.srv
	if srv == nil {
		t.Fatal("not serving")
	}
	f.end()
	select {
	case <-srv.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the listener outlived the end")
	}
	want := []string{"clear", "listen", "install", "clear"}
	if !slices.Equal(p.steps, want) || f.held != nil {
		t.Fatalf("got %v, want %v", p.steps, want)
	}
	// A read that was under way when the process stopped brings nothing back.
	f.apply(fleetSnapshotFromRows(peerRead()))
	f.end()
	if !slices.Equal(p.steps, want) {
		t.Fatalf("a late read touched the host: %v", p.steps)
	}
	// What stays behind names no process, so status can say that nothing answers.
	if last := p.saves[len(p.saves)-1]; last.PID != 0 || len(last.Domains) != 2 {
		t.Fatalf("the last word on this host: %+v", last)
	}
}

func TestAListenerThatFailsTakesItsRoutesDownAndComesBack(t *testing.T) {
	p := &fakeFleetPlatform{t: t}
	f := p.runtime()
	defer f.end()
	f.apply(fleetSnapshotFromRows(peerRead()))
	f.srv.Close() // as a failure would: the runtime did not ask for it
	deadline := time.Now().Add(10 * time.Second)
	for {
		f.mu.Lock()
		down := f.srv == nil
		f.mu.Unlock()
		if down {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the routes stayed behind a dead listener")
		}
		time.Sleep(5 * time.Millisecond)
	}
	st := f.state()
	if p.clears != 2 || st == nil || len(st.Routes) != 1 || !strings.Contains(st.Routes[0].Note, "stopped answering") {
		t.Fatalf("clears=%d state=%+v", p.clears, st)
	}
	f.apply(fleetSnapshotFromRows(peerRead()))
	if len(p.installs) != 2 || len(f.state().Routes) != 2 {
		t.Fatalf("the next read serves again: %v %+v", p.steps, f.state())
	}
}

// Without the rights for a route the address is left free for the service, and the platform's own
// words say what is missing.
func TestAProcessWithoutRightsBindsNothing(t *testing.T) {
	p := &fakeFleetPlatform{t: t, claimErr: fleetdns.ErrNeedsAdmin}
	f := p.runtime()
	defer f.end()
	f.apply(fleetSnapshotFromRows(peerRead()))
	f.apply(fleetSnapshotFromRows(peerRead()))
	if p.listens != 0 || p.clears != 0 || len(p.installs) != 1 || len(p.saves) != 0 {
		t.Fatalf("listens=%d clears=%d installs=%v saves=%v", p.listens, p.clears, p.installs, p.saves)
	}
}

func TestARouteThatCannotBeRemovedIsSaidAndTriedAgain(t *testing.T) {
	p := &fakeFleetPlatform{t: t, clearErr: errors.New("access denied")}
	f := p.runtime()
	f.apply(fleetSnapshotFromRows(noFleetRead))
	if st := f.state(); st == nil || !strings.Contains(st.Routes[0].Note, "access denied") {
		t.Fatalf("a route that stays must be said: %+v", st)
	}
	p.clearErr = nil
	f.apply(fleetSnapshotFromRows(noFleetRead))
	if f.state() != nil || f.held != nil {
		t.Fatalf("%+v", f.state())
	}
}

// The process that served is gone, or runs as another account: status still says what is true.
func TestWhaleStatusSaysWhenNothingAnswersTheNames(t *testing.T) {
	saved := fleetStandingFn
	t.Cleanup(func() { fleetStandingFn = saved })
	st := fleetdns.Standing{Domains: []string{"acme.internal"}, Hosts: 3}
	fleetStandingFn = func() (fleetdns.Standing, bool) { return st, true }

	cell, notes := whaleNamesCell(hostFleetNames())
	if cell != "acme.internal (not answered on this host now)" || len(notes) != 1 ||
		!strings.Contains(notes[0], "cannot be answered") || !strings.Contains(notes[0], "whisper service start") {
		t.Fatalf("cell %q notes %q", cell, notes)
	}
	st.PID, st.Started, st.Notes = os.Getpid(), procalive.Self(), []string{"names: could not bind"}
	cell, notes = whaleNamesCell(hostFleetNames())
	if cell != "acme.internal (3 hosts, members only)" || len(notes) != 1 || notes[0] != "names: could not bind" {
		t.Fatalf("cell %q notes %q", cell, notes)
	}
	// The recorded number belongs to another live process now, as after a kill or a restart: only the start differs.
	st.Started = "another start"
	if cell, _ = whaleNamesCell(hostFleetNames()); cell != "acme.internal (not answered on this host now)" {
		t.Fatalf("another process with the recorded pid reads as the one that serves: %q", cell)
	}
}

func TestAListenerThatCannotBindIsReportedNotFatal(t *testing.T) {
	p := &fakeFleetPlatform{t: t, listenErr: errors.New("address in use")}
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

// One line at the stop, and only when names were routed until then.
func TestTheStopSaysWhereFleetNamesAreAskedNow(t *testing.T) {
	line := "whisper: " + fleetNamesHandedBack + "\n"
	for _, c := range []struct {
		state fleetdns.State
		quiet bool
		clear error
		want  string
	}{
		{state: fleetdns.StateRouted, want: line},
		{state: fleetdns.StateRouted, quiet: true},
		{state: fleetdns.StateConflict},
		{state: fleetdns.StateRouted, clear: errors.New("access denied"),
			want: "whisper: a name route of this host's fleet could not be removed: access denied\n"},
	} {
		p := &fakeFleetPlatform{t: t}
		f := p.runtime()
		f.install = func(d []string) []fleetdns.Decision {
			return []fleetdns.Decision{{Domain: d[0], State: c.state}}
		}
		f.apply(fleetSnapshotFromRows(peerRead()))
		p.clearErr = c.clear
		quiet := g.quiet
		g.quiet = c.quiet
		_, stderr := captureStd(t, func() { f.end() })
		g.quiet = quiet
		if stderr != c.want {
			t.Errorf("%+v: the stop says %q", c, stderr)
		}
		// A service's own words go to its log; the one who stops it reads this record.
		if last := p.saves[len(p.saves)-1]; last.PID != 0 || last.Routed != (c.clear != nil) {
			t.Errorf("%+v: the record it leaves is %+v", c, last)
		}
	}
}

// The process before this one was killed: its record says that its route is in place. This one takes
// the route away and may be stopped before it has read a fleet, so it corrects the record at once.
func TestTheRecordOfAKilledProcessIsCorrectedWithItsRoute(t *testing.T) {
	left := fleetdns.Standing{Domains: []string{"acme.internal"}, Hosts: 2, Routed: true, PID: 4242, Started: "then"}
	for _, clearErr := range []error{nil, errors.New("access denied")} {
		p := &fakeFleetPlatform{t: t, clearErr: clearErr}
		f := p.runtime()
		f.last = func() (fleetdns.Standing, bool) { return left, true }
		f.mu.Lock()
		err := f.holdLocked()
		f.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if corrected := len(p.saves) == 1 && !p.saves[0].Routed && p.saves[0].PID == 0; corrected != (clearErr == nil) {
			t.Errorf("clear says %v, and the record before any read is %+v", clearErr, p.saves)
		}
		captureStd(t, func() { f.end() })
		if last := p.saves[len(p.saves)-1]; last.PID != 0 || last.Routed != (clearErr != nil) || !slices.Equal(last.Domains, left.Domains) {
			t.Errorf("clear says %v, and the stop leaves %+v", clearErr, last)
		}
	}

	// The route stays and no listener can be bound: what this process writes still says that it is there.
	p := &fakeFleetPlatform{t: t, clearErr: errors.New("access denied"), listenErr: errors.New("address in use")}
	f := p.runtime()
	f.last = func() (fleetdns.Standing, bool) { return left, true }
	f.apply(fleetSnapshotFromRows(peerRead()))
	if len(p.saves) != 1 || !p.saves[0].Routed || p.saves[0].PID != os.Getpid() {
		t.Errorf("%+v", p.saves)
	}
	captureStd(t, func() { f.end() })
}
