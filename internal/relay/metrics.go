// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay

import (
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
)

// metrics.go is the relay's Prometheus surface. No label carries an address or a name: drops are labelled by
// the reason, which names the budget the drop spent, so an operator can tell which limit is biting.

// dropReasons is every reason a datagram is dropped, listed so each series exists from the first scrape.
var dropReasons = []string{
	"bad_nonce",               // the pre-filter: one MAC, no lookup
	"bad_mac",                 // source-prefix budget
	"unknown_key",             // source-prefix budget
	"unknown_relay_key",       // source-prefix budget
	"failure_budget",          // a failure past its prefix's budget: not answered
	"success_budget",          // tunnel-key budget
	"nonce_reply_limit",       // per destination address and port
	"unverified_source",       // a handshake message from a source that never proved a key
	"precommit_forward_limit", // whale_relay_precommit_forward_dropped_total
	"rebind_limit",            // a commit change inside 5 s of the last
	"no_pair",                 // a type 1 whose mac1 names no listed pair at that endpoint
	"no_initiation",           // a type 2 answering no initiation the relay forwarded
	"not_forwarded",           // a type 2 from a source the initiation was not forwarded to
	"bad_mac1",                // a type 2 whose mac1 is not under the initiator's key
	"no_destination",          // a type 1 for a side with no verified source
	"uncommitted",             // a type 3 or 4 for a side with no commit
	"unknown_index",           // a type 3 or 4 whose index the relay never saw committed
	"malformed",               // neither WireGuard nor a relay control message
	"not_ours",                // arrived on an address that is not a relay endpoint
	"no_entropy",              // the random source failed
}

var counterNames = []string{
	"nonce_replies",
	"hellos_verified",
	"hellos_refreshed",
	"hellos_previous_key",
	"sources_verified",
	"sources_evicted",
	"sources_expired",
	"initiations_forwarded",
	"pending_evicted",
	"pending_recovered",
	"indices_evicted",
	"handshakes_committed",
	"commits",
	"rebinds",
	"data_forwarded",
}

// Metrics is a set of counters and gauges. It holds counts only.
type Metrics struct {
	mu       sync.Mutex        `relay:"config"`
	drops    map[string]uint64 `relay:"counter"`
	counters map[string]uint64 `relay:"counter"`

	pairs, rejected, shared int           `relay:"counter"`
	sharedKeys              int           `relay:"counter"`
	verified, committed     int           `relay:"counter"`
	listAge                 time.Duration `relay:"time"`
	verifyCount             uint64        `relay:"counter"`
	verifySeconds           float64       `relay:"counter"`
}

func newMetrics() *Metrics {
	m := &Metrics{drops: map[string]uint64{}, counters: map[string]uint64{}}
	for _, r := range dropReasons {
		m.drops[r] = 0
	}
	for _, c := range counterNames {
		m.counters[c] = 0
	}
	return m
}

func (m *Metrics) drop(reason string) {
	m.mu.Lock()
	m.drops[reason]++
	m.mu.Unlock()
}

func (m *Metrics) inc(name string) {
	m.mu.Lock()
	m.counters[name]++
	m.mu.Unlock()
}

func (m *Metrics) observeVerify(d time.Duration) {
	m.mu.Lock()
	m.verifyCount++
	m.verifySeconds += d.Seconds()
	m.mu.Unlock()
}

func (m *Metrics) setList(pairs, rejected, shared, sharedKeys int) {
	m.mu.Lock()
	m.pairs, m.rejected, m.shared, m.sharedKeys = pairs, rejected, shared, sharedKeys
	m.mu.Unlock()
}

func (m *Metrics) setState(verified, committed int, listAge time.Duration) {
	m.mu.Lock()
	m.verified, m.committed, m.listAge = verified, committed, listAge
	m.mu.Unlock()
}

// Drops is the count for one drop reason.
func (m *Metrics) Drops(reason string) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.drops[reason]
}

// Count is the value of one counter.
func (m *Metrics) Count(name string) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.counters[name]
}

// WritePrometheus writes the text exposition format.
func (m *Metrics) WritePrometheus(w io.Writer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fmt.Fprintln(w, "# HELP whale_relay_drops_total Datagrams the relay dropped, by the budget or rule that dropped them.")
	fmt.Fprintln(w, "# TYPE whale_relay_drops_total counter")
	reasons := make([]string, 0, len(m.drops))
	for r := range m.drops {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	for _, r := range reasons {
		fmt.Fprintf(w, "whale_relay_drops_total{reason=%q} %d\n", r, m.drops[r])
	}
	fmt.Fprintln(w, "# HELP whale_relay_precommit_forward_dropped_total Type 1s not forwarded before a commit, past one per side per destination per 5 s.")
	fmt.Fprintln(w, "# TYPE whale_relay_precommit_forward_dropped_total counter")
	fmt.Fprintf(w, "whale_relay_precommit_forward_dropped_total %d\n", m.drops["precommit_forward_limit"])
	names := make([]string, 0, len(m.counters))
	for n := range m.counters {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(w, "# TYPE whale_relay_%s_total counter\nwhale_relay_%s_total %d\n", n, n, m.counters[n])
	}
	gauge := func(name, help string, v float64) {
		fmt.Fprintf(w, "# HELP whale_relay_%s %s\n# TYPE whale_relay_%s gauge\nwhale_relay_%s %g\n", name, help, name, name, v)
	}
	gauge("pairs", "Pairs on the relay's last good list.", float64(m.pairs))
	gauge("pairs_rejected", "Rows of the last list refused (bad encoding, or a binding or holder proof that does not verify).", float64(m.rejected))
	gauge("shared_endpoints", "IPv4 ports that more than one pair shares.", float64(m.shared))
	gauge("shared_tunnel_keys", "Tunnel keys that more than one identity names on the last list, in refused rows too.", float64(m.sharedKeys))
	gauge("verified_sources", "Sources that proved a listed tunnel key.", float64(m.verified))
	gauge("committed_sides", "Pair sides committed to a source.", float64(m.committed))
	gauge("pair_list_age_seconds", "Age of the last good pair list.", m.listAge.Seconds())
	fmt.Fprintln(w, "# HELP whale_relay_verify_seconds Time spent handling a hello.")
	fmt.Fprintln(w, "# TYPE whale_relay_verify_seconds summary")
	fmt.Fprintf(w, "whale_relay_verify_seconds_sum %g\nwhale_relay_verify_seconds_count %d\n", m.verifySeconds, m.verifyCount)
}
