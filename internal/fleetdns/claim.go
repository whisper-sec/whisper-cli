// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package fleetdns

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// claim.go says which process serves the fleet names on this host. A route points at a fixed
// loopback address, so exactly one process may answer there, and the route is only right while
// that process does. The claim is an exclusive hold on a file that only an administrator can open;
// the system drops it when the process ends, however it ends. Whoever holds it owns every route of
// ours on the host: it removes what an earlier process left before it serves, and removes its own
// before it stops.
// The claim says who serves, not a look at the listener's address.

var (
	// ErrServed means another whisper process on this host holds the claim.
	ErrServed = errors.New("another whisper process on this host serves the fleet names")
	// ErrNeedsAdmin means this process may not serve the names behind a route.
	ErrNeedsAdmin = errors.New("only an administrator's process can route the fleet names of this host")
)

// Claim is the held right to serve this host's fleet names.
type Claim struct {
	once    sync.Once
	release func()
}

// Release gives the claim up. Safe on nil and more than once.
func (c *Claim) Release() {
	if c == nil {
		return
	}
	c.once.Do(func() {
		if c.release != nil {
			c.release()
		}
	})
}

const (
	claimFile    = "fleet-names.lock"
	standingFile = "fleet-names.json"
)

// Standing is what the process that holds the claim last said about this host's fleet names. It
// stays on disk when that process ends, which is how `whale status` can say that the names cannot
// be answered. It holds nothing the routes do not already show to every account on the host.
type Standing struct {
	Domains []string `json:"domains"`
	Hosts   int      `json:"hosts"`
	// Routed is whether any of them has a route of ours.
	Routed bool `json:"routed,omitempty"`
	// Notes are plain sentences for `whale status`, empty when every domain is routed.
	Notes []string `json:"notes,omitempty"`
	// PID and Started name the process, as every other record of ours does.
	PID     int    `json:"pid"`
	Started string `json:"started,omitempty"`
}

// SaveStanding writes s for every account on this host to read. Only the holder of the claim calls
// it. Where a platform gets no route there is nothing to say.
func SaveStanding(s Standing) error {
	dir := stateDir()
	if dir == "" {
		return nil
	}
	return saveStanding(dir, s)
}

// LoadStanding reads what the last holder of the claim said.
func LoadStanding() (Standing, bool) {
	dir := stateDir()
	if dir == "" {
		return Standing{}, false
	}
	return loadStanding(dir)
}

// ForgetStanding removes the record: this host is in no fleet any more.
func ForgetStanding() {
	if dir := stateDir(); dir != "" {
		_ = secfile.Remove(filepath.Join(dir, standingFile))
	}
}

func saveStanding(dir string, s Standing) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return secfile.WriteFileAtomicMode(filepath.Join(dir, standingFile), b, 0o644)
}

// loadStanding keeps only domains that can be fleet domains, so nothing else in the file reaches a
// terminal as one.
func loadStanding(dir string) (Standing, bool) {
	b, err := os.ReadFile(filepath.Join(dir, standingFile))
	if err != nil {
		return Standing{}, false
	}
	var s Standing
	if json.Unmarshal(b, &s) != nil {
		return Standing{}, false
	}
	var domains []string
	for _, raw := range s.Domains {
		if c, ok := CanonicalDomain(raw); ok {
			domains = append(domains, strings.TrimSuffix(c, "."))
		}
	}
	s.Domains = domains
	return s, len(domains) > 0
}
