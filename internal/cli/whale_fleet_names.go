// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/whisper-sec/whisper-cli/internal/fleetdns"
	"github.com/whisper-sec/whisper-cli/internal/procalive"
	"github.com/whisper-sec/whisper-cli/internal/wgtun"
)

// whale_fleet_names.go keeps a member's fleet names (<host>.<fleet>.internal)
// in step with the peer map, and owns the two things that serve them on this host: the local
// listener, and the OS split-DNS route that sends the fleet's domain to it.
//
// The names come from the rows the node already reads every minute (op:list{kind:'whale',
// view:'peers'}): the header names the fleet's domains (two during a rename overlap) and each row
// names its peer's member label. Those rows are filtered by the reachability that decides who may
// dial whom, so the names this node can resolve are exactly the hosts it may reach, and nothing is
// fetched that the node did not already have.
//
// A read that fails changes nothing: the names already held keep answering, the same fail-open
// rule as the peer map itself. A read that succeeds and names no fleet domain withdraws the names.

// The route and the listener live and end together. One process on the host holds the claim to serve
// the names (fleetdns.TakeClaim); it removes the routes an earlier process left before it does
// anything else, installs its own only once its listener answers, and removes them when the listener
// fails and before it stops itself.

// whaleFleetNames is this process's fleet-name runtime. One per process, because the listener binds a
// fixed loopback address and the OS route points at it.
var whaleFleetNames = &fleetRuntime{
	claim:   fleetdns.TakeClaim,
	install: fleetdns.Install,
	listen:  fleetdns.Listen,
	clear:   func() error { _, err := fleetdns.Remove(nil); return err },
	last:    fleetdns.LoadStanding,
	save:    fleetdns.SaveStanding,
	forget:  fleetdns.ForgetStanding,
	stops:   fleetStops(),
	usual:   stopAsUsual,
}

type fleetRuntime struct {
	store fleetdns.Store

	// These are seams: production goes through the platform, a test records. clear removes every
	// route of ours on the host and is called only while the claim is held. last, save and
	// forget keep what `whale status` reads when this process is gone; nil where a test does not look.
	claim   func() (*fleetdns.Claim, error)
	clear   func() error
	install func(domains []string) []fleetdns.Decision
	listen  func(addr string, names *fleetdns.Store) (*fleetdns.Server, error)
	last    func() (fleetdns.Standing, bool)
	save    func(fleetdns.Standing) error
	forget  func()
	// stops watches for a stop signal while the claim is held; usual is that signal's own effect.
	stops *stopWatch
	usual func(os.Signal)

	mu         sync.Mutex
	held       *fleetdns.Claim
	starting   bool // begin was called and its work is still to do
	ended      bool // this process is stopping: nothing is served or installed any more
	clean      bool // no route of ours is left on the host, as of this process's last look
	srv        *fleetdns.Server
	listenNote string
	domains    []string
	decisions  []fleetdns.Decision
	installed  bool
	routed     bool // a route of ours is in place, until a removal has worked
	saved      *fleetdns.Standing
}

// begin removes the routes an earlier process left, before the first peer-map read: a process that
// was killed, or a machine that lost power, removed none. It returns at once, because on Windows the
// removal runs a program; the first read waits for it.
func (f *fleetRuntime) begin() {
	f.mu.Lock()
	f.ended, f.starting = false, true
	f.mu.Unlock()
	go func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.startLocked()
	}()
}

// startLocked is begin's work, done once by whoever gets there first: begin itself, or the end of a
// process that stopped before begin ran.
func (f *fleetRuntime) startLocked() {
	if f.starting {
		f.starting = false
		_ = f.holdLocked() // a refusal is said by the read that needs the claim
	}
}

// end takes this host's routes down, then the listener behind them, then lets the claim go. It is the
// last thing a process does with the names, and it is safe to call when there are none.
func (f *fleetRuntime) end() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.endLocked()
}

// stopped is a stop signal no command of this process waits for: the names end, then the signal has
// its usual effect. The lock is kept, so a command that ends at the same moment waits here in its own
// end() and cannot leave with another exit status.
func (f *fleetRuntime) stopped(sig os.Signal) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.endLocked()
	f.usual(sig)
}

func (f *fleetRuntime) endLocked() {
	f.startLocked()
	f.ended = true
	if f.held != nil {
		routed := f.routed
		if err := f.removeRoutesLocked(); err != nil {
			fmt.Fprintf(os.Stderr, "whisper: a name route of this host's fleet could not be removed: %s\n", terminalSafe(err.Error()))
		} else if routed && !g.quiet {
			fmt.Fprintln(os.Stderr, "whisper: "+fleetNamesHandedBack)
		}
	}
	f.stopListenerLocked()
	f.unservedLocked()
	f.letGoLocked()
}

// unservedLocked corrects the record of a process that serves no more: whether its route is left, and
// that no process answers, whoever gets its number next.
func (f *fleetRuntime) unservedLocked() {
	if f.saved != nil && f.save != nil {
		st := *f.saved
		st.Routed, st.PID, st.Started = f.routed, 0, ""
		_ = f.save(st)
		f.saved = nil
	}
}

// fleetNamesHandedBack is the one line a stop says.
const fleetNamesHandedBack = "fleet names are now asked at the computer's own resolver"

// letGoLocked gives the claim up. Without it there is nothing of ours a stop signal could leave.
func (f *fleetRuntime) letGoLocked() {
	f.held.Release()
	f.held = nil
	f.stops.stop()
}

// holdLocked takes the claim if this process does not hold it, and then makes sure that no route of
// ours is left from before (clean says whether that worked). While another process holds the claim
// nothing on the host is touched. The record of a process that was killed says that its route is in
// place; it is this process's to correct, also if it stops before it has served anything itself.
func (f *fleetRuntime) holdLocked() error {
	if f.held == nil {
		c, err := f.claim()
		if err != nil {
			return err
		}
		f.held, f.clean = c, false
		if f.last != nil {
			if st, ok := f.last(); ok && st.Routed {
				f.saved, f.routed = &st, true
			}
		}
		f.stops.start(f.stopped)
	}
	if f.srv == nil {
		if f.removeRoutesLocked() == nil && f.saved != nil && f.saved.Routed {
			f.unservedLocked()
		}
	}
	return nil
}

// removeRoutesLocked removes every route of ours, unless the last look already left none.
func (f *fleetRuntime) removeRoutesLocked() error {
	f.decisions, f.installed = nil, false
	if f.clean {
		return nil
	}
	err := f.clear()
	f.clean = err == nil
	if f.clean {
		f.routed = false
	}
	return err
}

func (f *fleetRuntime) stopListenerLocked() {
	if f.srv != nil {
		srv := f.srv
		f.srv = nil // before the close, so watch sees a stop that was meant
		srv.Close()
	}
}

// apply takes one good peer-map read: it replaces the names, starts the listener on the first
// fleet domain, and re-decides the OS routes whenever the set of domains changes.
//
// A route is installed only once the listener is bound. Without it the route would send the fleet's
// names to whatever else holds that address, or to nothing, so the bind is retried on every read
// and the route waits for it.
func (f *fleetRuntime) apply(snap *fleetdns.Snapshot) {
	f.store.Set(snap)
	domains := snap.Domains()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ended {
		return
	}
	if len(domains) == 0 {
		f.leaveLocked()
		return
	}
	defer f.saveLocked(snap)
	if err := f.holdLocked(); err != nil {
		f.refusedLocked(domains, err)
		return
	}
	if f.srv == nil {
		srv, err := f.listen(fleetdns.ListenAddr, &f.store)
		if err != nil {
			f.domains = domains
			f.listenNote = "names: the local listener could not bind " + fleetdns.ListenAddr + " (" + err.Error() +
				"), so this host has no route for its fleet names; they still resolve through the whisper proxy"
			if !f.clean {
				f.listenNote = "names: the local listener could not bind " + fleetdns.ListenAddr + " (" + err.Error() +
					"), and the route an earlier session left could not be removed"
			}
			return
		}
		f.srv = srv
		go f.watch(srv)
	}
	f.listenNote = ""
	if f.installed && slices.Equal(domains, f.domains) {
		return
	}
	// Only routes carrying the marker are ever touched; one for a domain that is gone goes here too.
	f.clean = false
	f.decisions = f.install(domains)
	f.domains, f.installed = domains, true
	f.routed = slices.ContainsFunc(f.decisions, func(d fleetdns.Decision) bool { return d.State == fleetdns.StateRouted })
}

// leaveLocked is a good read that names no fleet: the node left, perhaps while no process of ours
// ran. The routes go, then the listener, and the claim is let go so another session of this host can
// serve. A removal that failed is tried again on the next read, and the claim is kept for it.
func (f *fleetRuntime) leaveLocked() {
	f.domains, f.listenNote = nil, ""
	if f.held == nil && f.clean {
		return
	}
	if f.holdLocked() != nil { // another process's, or no rights: nothing of this one's to take down
		f.decisions, f.installed = nil, false
		return
	}
	if err := f.removeRoutesLocked(); err != nil {
		f.listenNote = "names: a name route of an earlier fleet could not be removed (" + err.Error() + ")"
		return
	}
	f.stopListenerLocked()
	if f.forget != nil {
		f.forget()
	}
	f.saved = nil
	f.letGoLocked()
}

// refusedLocked says why this process does not serve the names. The proxy still answers them.
func (f *fleetRuntime) refusedLocked(domains []string, err error) {
	switch {
	case errors.Is(err, fleetdns.ErrNeedsAdmin):
		// The platform says it per domain, beside a conflict it finds. No listener is bound: without
		// a route nothing asks it, and it would hold the address the service needs.
		f.listenNote = ""
		if !f.installed || !slices.Equal(domains, f.domains) {
			f.decisions, f.installed = f.install(domains), true
		}
	case errors.Is(err, fleetdns.ErrServed):
		f.decisions, f.installed = nil, false
		f.listenNote = "names: " + err.Error() + "; in this session they resolve through its own proxy"
	default:
		f.decisions, f.installed = nil, false
		f.listenNote = "names: this host has no usable route for its fleet names (" + err.Error() +
			"); they still resolve through the whisper proxy"
	}
	f.domains = domains
}

// watch takes the routes down when the listener stops without having been asked to. The next read
// starts another one.
func (f *fleetRuntime) watch(srv *fleetdns.Server) {
	<-srv.Done()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.srv != srv {
		return
	}
	err := f.removeRoutesLocked()
	f.stopListenerLocked()
	f.listenNote = "names: the local listener stopped answering, so its route was removed; it is started again within " +
		"a few minutes, and fleet names still resolve through the whisper proxy"
	if err != nil {
		f.listenNote = "names: the local listener stopped answering and its route could not be removed (" + err.Error() + ")"
	}
	f.saveLocked(f.store.Load())
}

// saveLocked leaves what this host's names are doing where every account can read it, when it
// changed. Only the holder of the claim speaks for the host.
func (f *fleetRuntime) saveLocked(snap *fleetdns.Snapshot) {
	if f.held == nil || f.save == nil {
		return
	}
	st := fleetdns.Standing{Domains: snap.Domains(), Hosts: snap.Hosts(), Routed: f.routed,
		PID: os.Getpid(), Started: procalive.Self()}
	for _, d := range f.decisions {
		if d.State != fleetdns.StateRouted && d.Note != "" {
			st.Notes = append(st.Notes, d.Note)
		}
	}
	if f.listenNote != "" {
		st.Notes = append(st.Notes, f.listenNote)
	}
	if f.saved != nil && slices.Equal(f.saved.Domains, st.Domains) && f.saved.Hosts == st.Hosts &&
		f.saved.Routed == st.Routed && slices.Equal(f.saved.Notes, st.Notes) &&
		f.saved.PID == st.PID && f.saved.Started == st.Started {
		return
	}
	if err := f.save(st); err != nil {
		debugf("whale: the names record of this host was not written: %v", err)
		return
	}
	f.saved = &st
}

// fleetStandingFn reads what the process that serves this host's names last said. A seam for tests.
var fleetStandingFn = fleetdns.LoadStanding

// standingServed is whether the process that wrote st still runs.
func standingServed(st fleetdns.Standing) bool {
	return pidAlive(st.PID) && procalive.SameStart(st.PID, st.Started)
}

// hostFleetNames is the names block for a host whose names are served by a process this account
// cannot see, or were served by one that has ended. nil when no process ever served any here.
func hostFleetNames() *wgtun.PathNamesRecord {
	st, ok := fleetStandingFn()
	if !ok {
		return nil
	}
	rec := &wgtun.PathNamesRecord{Domains: st.Domains, Hosts: st.Hosts}
	if !standingServed(st) {
		rec.Hosts = 0
		for _, d := range st.Domains {
			rec.Routes = append(rec.Routes, wgtun.PathNameRouteRec{Domain: d, State: string(fleetdns.StateNotAnswered),
				Note: "names: names under " + d + " cannot be answered on this host now, because the whisper process that served them " +
					"is not running; `whisper service start` starts the installed service"})
		}
		return rec
	}
	for _, n := range st.Notes {
		rec.Routes = append(rec.Routes, wgtun.PathNameRouteRec{State: string(fleetdns.StateFailed), Note: terminalSafe(n)})
	}
	return rec
}

// state is the names block `whale status` reads from the published path record.
func (f *fleetRuntime) state() *wgtun.PathNamesRecord {
	snap := f.store.Load()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(snap.Domains()) == 0 && len(f.decisions) == 0 && f.listenNote == "" {
		return nil
	}
	rec := &wgtun.PathNamesRecord{Domains: snap.Domains(), Hosts: snap.Hosts()}
	if f.srv != nil {
		rec.Listen = f.srv.Addr()
	}
	for _, d := range f.decisions {
		rec.Routes = append(rec.Routes, wgtun.PathNameRouteRec{Domain: d.Domain, State: string(d.State), Note: d.Note})
	}
	if f.listenNote != "" {
		rec.Routes = append(rec.Routes, wgtun.PathNameRouteRec{State: string(fleetdns.StateFailed), Note: f.listenNote})
	}
	return rec
}

// fleetSnapshotFromRows reads the fleet names out of a good peer-map read: the header's
// fleet_domains and member_label (this node's own name, at its own address), and each row's
// member_label at its address. A row whose label or address cannot be read names nothing.
func fleetSnapshotFromRows(records []map[string]any) *fleetdns.Snapshot {
	var domains []string
	hosts := map[string]netip.Addr{}
	for _, rec := range records {
		item := rec
		if m, ok := rec["item"].(map[string]any); ok {
			item = m
		}
		if b, ok := item["self"].(bool); ok && b {
			domains = stringList(item["fleet_domains"])
		}
		label := strings.ToLower(strings.TrimSpace(field(item, "member_label")))
		if label == "" {
			continue
		}
		addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(field(item, "address", "addr128")), "[]"))
		if err != nil {
			continue
		}
		if _, dup := hosts[label]; dup {
			// Two rows claiming one label is a plane this client does not trust for that name; it
			// answers neither rather than pick one (the box resolver declines the same way).
			hosts[label] = netip.Addr{}
			continue
		}
		hosts[label] = addr.Unmap()
	}
	for l, a := range hosts {
		if !a.IsValid() {
			delete(hosts, l)
		}
	}
	return fleetdns.NewSnapshot(domains, hosts)
}

// stringList reads a JSON list of strings, or one comma-separated string, liberally.
func stringList(v any) []string {
	switch t := v.(type) {
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case []string:
		return t
	case string:
		var out []string
		for _, s := range strings.Split(t, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
