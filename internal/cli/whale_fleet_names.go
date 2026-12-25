// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/whisper-sec/whisper-cli/internal/fleetdns"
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

// whaleFleetNames is this process's fleet-name runtime. One per process, because the listener binds a
// fixed loopback address and the OS route points at it.
var whaleFleetNames = &fleetRuntime{
	install: fleetdns.Install,
	listen:  fleetdns.Listen,
	clear:   func() { _, _ = fleetdns.Remove(fleetdns.ListenerInUse) },
}

type fleetRuntime struct {
	store fleetdns.Store

	// install, listen and clear are seams: production routes through the platform, a test records.
	// clear removes what an earlier process of ours installed, unless another one still serves it.
	clear   func()
	install func(domains []string) []fleetdns.Decision
	listen  func(addr string, names *fleetdns.Store) (*fleetdns.Server, error)

	mu         sync.Mutex
	srv        *fleetdns.Server
	listenNote string
	domains    []string
	decisions  []fleetdns.Decision
	installed  bool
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
	if len(domains) > 0 && f.srv == nil {
		srv, err := f.listen(fleetdns.ListenAddr, &f.store)
		if err != nil {
			f.listenNote = "names: the local listener could not bind " + fleetdns.ListenAddr + " (" + err.Error() +
				"), so no route was installed; fleet names still resolve through the whisper proxy"
			return
		}
		f.srv = srv
	}
	f.listenNote = ""
	if f.installed && slices.Equal(domains, f.domains) {
		return
	}
	if len(domains) == 0 && !f.installed {
		// The first read names no fleet: the node left while no process of ours ran, and the route
		// the last one installed still points at a listener that will not come back.
		f.clear()
	} else {
		// An emptied set is applied too, which removes the routes this process installed. Only
		// routes carrying the marker are ever touched.
		f.decisions = f.install(domains)
	}
	f.domains, f.installed = domains, true
}

// state is the names block `whale status` reads from the published path record.
func (f *fleetRuntime) state() *wgtun.PathNamesRecord {
	snap := f.store.Load()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(snap.Domains()) == 0 && len(f.decisions) == 0 {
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
