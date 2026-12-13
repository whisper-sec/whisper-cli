// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"sync"
	"testing"
	"time"
)

// directIdlePair is a shared pair gone direct with idle monitors, every pass driven by the test, and one read of
// a's device that a pass has already taken in, so a second pass from it sees nothing new.
func directIdlePair(t *testing.T) (*sharedPair, deviceRead) {
	t.Helper()
	idle := func(dir string) Options {
		o := onewayOpts(dir)
		o.HealthInterval = time.Hour // idle monitors: every pass is driven here
		return o
	}
	p := startSharedPairWith(t, idle)
	pass := func(now time.Time) {
		for _, n := range []*natNode{p.a, p.b} {
			if read, ok := n.tun.readPeers(); ok {
				n.tun.directPass(now, read)
			}
		}
	}
	if err := p.a.tun.SetDirectPeers([]Peer{directRowTo(t, p.b)}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // a stagger between the two arms (see goDirectWith), an ordering and not a wait
	if err := p.b.tun.SetDirectPeers([]Peer{directRowTo(t, p.a)}); err != nil {
		t.Fatal(err)
	}
	if !waitFor(liveness, func() bool { pass(time.Now()); return p.directEverywhere(t) }) {
		t.Fatalf("the pair never went direct: %s", p.devices(t))
	}
	read, ok := p.a.tun.readPeers()
	if !ok {
		t.Fatal("could not read a's device")
	}
	p.a.tun.directPass(time.Now(), read)
	if p.a.tun.PathTo(p.b.addr) == "relayed" {
		t.Fatalf("a withdrew on the pass that took the read in, before the stall: %s", p.describe(t))
	}
	return p, read
}

// stalledRead hands back read, and moves the clock on by stall while it does: a read that waited (on the device's
// lock, or on a host that stopped running the process) between the clock taken before it and the one after.
func stalledRead(clock *time.Time, read deviceRead, stall time.Duration) func() (deviceRead, bool) {
	return func() (deviceRead, bool) {
		*clock = clock.Add(stall)
		return read, true
	}
}

// TestMonitor_AStallAfterTheReadCannotAgeIt: one monitor observation is a clock and a device read, and a stall can
// fall between the two. Here the read is one the monitor has already taken in, so it holds nothing new, and the
// clock moves on while it is handed back: the stall. The observation starts a second inside the dead-path window and
// the stall ends a second past it, so the order of the two decides the pass. Clock first, the pass is judged at its
// start, inside the window, and the path stays. Read first, a read from before the stall would be judged at its end,
// and a path is withdrawn on a read older than the clock it is judged by.
func TestMonitor_AStallAfterTheReadCannotAgeIt(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device monitor test in -short")
	}
	t.Parallel()
	heavy(t)
	p, read := directIdlePair(t)
	demotes, _, _, lastSeen := peerTimes(p.a, p.b)
	p.a.tun.mu.Lock()
	dead := orDur(p.a.tun.directDead, directDeadAfter)
	p.a.tun.mu.Unlock()

	start := lastSeen.Add(dead - time.Second)
	clock := start
	now, _, ok := p.a.tun.observeAndPass(func() time.Time { return clock }, stalledRead(&clock, read, 2*time.Second))
	if !ok {
		t.Fatal("the observation handed back no read")
	}
	if !now.Equal(start) {
		t.Errorf("the pass is stamped %v after the last evidence, want %v: its clock was not taken before the read",
			now.Sub(lastSeen), dead-time.Second)
	}
	if after, _, _, _ := peerTimes(p.a, p.b); after != demotes || p.a.tun.PathTo(p.b.addr) == "relayed" {
		t.Fatalf("a withdrew on a read taken a second inside the %v window and judged after the stall: %s", dead, p.describe(t))
	}
}

// TestMonitor_AStallBeforeTheReadCannotDeferAKick is the other half. A pass also decides whether this end has gone
// too long without sending to a routed peer and must be kicked into sending a keepalive (keepHeard), and that is a
// deadline: judged against a clock taken before a read that then waited, it is judged early and the kick is put
// off by the whole wait. Here the last send is stamped so that the pass starts a second inside kickEvery and its
// read returns a second past it, with nothing sent meanwhile. The kick is due, and must be sent on this pass.
func TestMonitor_AStallBeforeTheReadCannotDeferAKick(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device monitor test in -short")
	}
	t.Parallel()
	heavy(t)
	p, read := directIdlePair(t)
	key := p.b.pubHex
	var mu sync.Mutex
	var kicks []time.Time
	p.a.tun.mu.Lock()
	every := p.a.tun.kickEvery() // the idle monitor's: the clock below is the test's, so its length does not matter
	d := p.a.tun.direct[key]
	if d == nil || !d.promoted || !d.routed {
		p.a.tun.mu.Unlock()
		t.Fatalf("a's peer for b is not promoted and routed: %s", p.describe(t))
	}
	// The pass starts a second after the last evidence from b, so the path is live, and the last send from here
	// is stamped so that the pass starts a second inside the kick interval: nothing has left since (the count
	// is the one the read shows). The idle monitor's interval is longer than the dead window, which is why the
	// send is stamped back from the pass and not the pass forward from the send.
	start := d.lastSeen.Add(time.Second)
	d.txAt, d.tx, d.kicked = start.Add(time.Second-every), read.sent[key], false
	p.a.tun.keepHeardTrace = func(k string, _, now time.Time, grew, kicked bool) {
		if k == key && kicked {
			mu.Lock()
			kicks = append(kicks, now)
			mu.Unlock()
		}
	}
	p.a.tun.mu.Unlock()
	defer func() {
		p.a.tun.mu.Lock()
		p.a.tun.keepHeardTrace = nil
		p.a.tun.mu.Unlock()
	}()

	clock := start
	if _, _, ok := p.a.tun.observeAndPass(func() time.Time { return clock }, stalledRead(&clock, read, 2*time.Second)); !ok {
		t.Fatal("the observation handed back no read")
	}
	mu.Lock()
	n := len(kicks)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("a pass whose read returned a second past the %v kick interval, with nothing sent, kicked %d times, want once: "+
			"the deadline was judged against the clock from before the read", every, n)
	}
	if p.a.tun.PathTo(p.b.addr) == "relayed" {
		t.Fatalf("the pass withdrew the path it was meant to keep heard: %s", p.describe(t))
	}
}

// TestMonitor_AStallBeforeTheReadCannotBackdateEvidence is the third. What a read sees from the far end can have
// arrived at any time up to the read, including while the read waited, so evidence is stamped no earlier than the
// read returned. Here the read waits two seconds and sees b's bytes grow; the evidence is stamped when it returned.
// A later pass a second short of the window from that stamp, with nothing new, must not withdraw: those bytes may
// have landed just before the read did, and stamped when the pass began they would read as a whole window old.
func TestMonitor_AStallBeforeTheReadCannotBackdateEvidence(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device monitor test in -short")
	}
	t.Parallel()
	heavy(t)
	p, read := directIdlePair(t)
	key := p.b.pubHex
	_, _, _, lastSeen := peerTimes(p.a, p.b)
	p.a.tun.mu.Lock()
	dead := orDur(p.a.tun.directDead, directDeadAfter)
	d := p.a.tun.direct[key]
	if d == nil || !d.promoted {
		p.a.tun.mu.Unlock()
		t.Fatalf("a's peer for b is not promoted: %s", p.describe(t))
	}
	grown := read
	grown.received = map[string]uint64{}
	for k, v := range read.received {
		grown.received[k] = v
	}
	grown.received[key] = d.rx + 1 // b's bytes grew: this read is evidence
	p.a.tun.mu.Unlock()

	start := lastSeen.Add(time.Second)
	clock := start
	if _, _, ok := p.a.tun.observeAndPass(func() time.Time { return clock }, stalledRead(&clock, grown, 2*time.Second)); !ok {
		t.Fatal("the observation handed back no read")
	}
	returned := clock
	if _, _, _, stamped := peerTimes(p.a, p.b); !stamped.Equal(returned) {
		t.Errorf("the evidence is stamped %v after the pass began, want %v: it was not stamped when the read returned",
			stamped.Sub(start), returned.Sub(start))
	}
	demotes, _, _, _ := peerTimes(p.a, p.b)
	clock = returned.Add(dead - time.Second)
	if _, _, ok := p.a.tun.observeAndPass(func() time.Time { return clock }, func() (deviceRead, bool) { return grown, true }); !ok {
		t.Fatal("the observation handed back no read")
	}
	if after, _, _, _ := peerTimes(p.a, p.b); after != demotes || p.a.tun.PathTo(p.b.addr) == "relayed" {
		t.Fatalf("a withdrew %v after a read that saw b's bytes returned, inside the %v window: %s", dead-time.Second, dead, p.describe(t))
	}
}

// TestMonitor_AStallBeforeTheReadCannotPostdateASend pins where a send from this end is counted from. A send the
// read sees for the first time left after the read before it, and that read is known only to have been taken
// after its own first clock: so the send is counted from there, the earliest it can have left. Here the earlier
// read waits two seconds and sees nothing new; the send it missed is then seen, and must be counted from the
// clock taken before the stalled read, not from when it returned.
func TestMonitor_AStallBeforeTheReadCannotPostdateASend(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device monitor test in -short")
	}
	t.Parallel()
	heavy(t)
	p, read := directIdlePair(t)
	key := p.b.pubHex
	p.a.tun.mu.Lock()
	d := p.a.tun.direct[key]
	if d == nil || !d.promoted {
		p.a.tun.mu.Unlock()
		t.Fatalf("a's peer for b is not promoted: %s", p.describe(t))
	}
	start := d.lastSeen.Add(time.Second)
	d.tx, d.kicked = read.sent[key], false
	p.a.tun.mu.Unlock()

	clock := start
	if _, _, ok := p.a.tun.observeAndPass(func() time.Time { return clock }, stalledRead(&clock, read, 2*time.Second)); !ok {
		t.Fatal("the observation handed back no read")
	}
	sent := read
	sent.sent = map[string]uint64{}
	for k, v := range read.sent {
		sent.sent[k] = v
	}
	sent.sent[key] = read.sent[key] + 32 // a send from here the stalled read did not see
	clock = clock.Add(time.Second)
	if _, _, ok := p.a.tun.observeAndPass(func() time.Time { return clock }, func() (deviceRead, bool) { return sent, true }); !ok {
		t.Fatal("the observation handed back no read")
	}
	p.a.tun.mu.Lock()
	txAt := p.a.tun.direct[key].txAt
	p.a.tun.mu.Unlock()
	if !txAt.Equal(start) {
		t.Fatalf("the send is counted from %v after the stalled pass began, want 0s: it may have left while that read waited",
			txAt.Sub(start))
	}
}
