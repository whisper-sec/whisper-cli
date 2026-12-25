// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package egress

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/peerid"
)

// The holder's own client must not be refused because the host was busy. These tests
// pin the three ways a lookup can end unknown (every slot taken, no socket found, an untrusted
// reader), that each one says which it was, and that a transient miss is looked at twice.

// exchangeWithin is exchange with a caller-chosen quiet period, for a gate that may wait up to
// lookupWait before it answers.
func exchangeWithin(t *testing.T, addr string, raw []byte, quiet time.Duration) []byte {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(raw); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(quiet))
	out, _ := io.ReadAll(c)
	return out
}

// waitLog waits for the refusal line, which is written after the reply bytes.
func (f *gateFixture) waitLog(t *testing.T, want string) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := f.logText()
		if strings.Contains(got, want) || time.Now().After(deadline) {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// holdAllLookupSlots takes every lookup slot and returns the function that gives them back.
func holdAllLookupSlots(t *testing.T, g *gate) func() {
	t.Helper()
	for i := 0; i < lookupMax; i++ {
		if !g.acquireLookup() {
			t.Fatalf("slot %d was not free", i)
		}
	}
	released := false
	return func() {
		if released {
			return
		}
		released = true
		for i := 0; i < lookupMax; i++ {
			g.releaseLookup()
		}
	}
}

func TestGateEveryLookupSlotBusyRefusesAndSaysItWasLoad(t *testing.T) {
	f := newGateFixture(t, "u:1000")
	f.arm(Access{Mode: ShareOwner, Secret: testSecret})
	f.as("u:1000", false, true)
	release := holdAllLookupSlots(t, &f.p.gate)
	t.Cleanup(release)
	start := time.Now()
	got := exchangeWithin(t, f.p.Addr(), []byte{5, 1, 0}, lookupWait+2*time.Second)
	if !bytes.Equal(got, []byte{5, 0xFF}) {
		t.Fatalf("a client the gate could not look up was admitted on no-auth: % x", got)
	}
	if el := time.Since(start); el < lookupWait-50*time.Millisecond {
		t.Fatalf("gave up after %v, before the %v lookup wait", el, lookupWait)
	}
	if log := f.waitLog(t, "busy"); !strings.Contains(log, "every socket lookup stayed busy") {
		t.Fatalf("the refusal does not say it was load: %q", log)
	}
	busy, miss, untrusted := f.p.UnidentifiedPeers()
	if busy != 1 || miss != 0 || untrusted != 0 {
		t.Fatalf("unidentified = busy %d, miss %d, untrusted %d; want 1, 0, 0", busy, miss, untrusted)
	}
	// The credential still admits a client whose lookup never ran.
	got = exchangeWithin(t, f.p.Addr(), cat([]byte{5, 1, 2}, rfc1929("w", testSecret)), lookupWait+2*time.Second)
	if !bytes.Equal(got, []byte{5, 2, 1, 0}) {
		t.Fatalf("the credential did not admit while the slots were busy: % x", got)
	}
}

func TestGateSlotFreedWithinTheWaitAdmitsTheOwner(t *testing.T) {
	f := newGateFixture(t, "u:1000")
	f.arm(Access{Mode: ShareOwner, Secret: testSecret})
	f.as("u:1000", false, true)
	release := holdAllLookupSlots(t, &f.p.gate)
	t.Cleanup(release)
	// 400 ms is past the old 250 ms wait that refused the holder's own burst under load.
	go func() { time.Sleep(400 * time.Millisecond); release() }()
	got := exchangeWithin(t, f.p.Addr(), cat([]byte{5, 1, 0}, socksConnect("t.example", 443)), lookupWait+2*time.Second)
	if !bytes.HasPrefix(got, []byte{5, 0}) {
		t.Fatalf("the owner was refused although a slot came free inside the wait: % x", got)
	}
	if busy, _, _ := f.p.UnidentifiedPeers(); busy != 0 {
		t.Fatalf("a lookup that got its slot was counted busy: %d", busy)
	}
}

// TestGateAFreeSlotIsTakenEvenWhenTheWaitIsOver: on a starved host the goroutine reaches the select
// after its own timer ran out, with a slot free and the timer ready together. The select picks
// between them at random, so half of these would refuse the holder's only client as load.
// A closed channel is that timer, with no clock and no load in the test.
func TestGateAFreeSlotIsTakenEvenWhenTheWaitIsOver(t *testing.T) {
	over := make(chan time.Time)
	close(over)
	var g gate
	for i := 0; i < 1000; i++ {
		if !g.acquireLookupBy(over) {
			t.Fatalf("try %d gave up with every lookup slot free", i)
		}
		g.releaseLookup()
	}
	// The bound still holds: with every slot taken, a wait that is over is a refusal.
	release := holdAllLookupSlots(t, &g)
	defer release()
	if g.acquireLookupBy(over) {
		t.Fatalf("a lookup ran beside the %d that the cap allows", lookupMax)
	}
}

// startCountingLookup replaces the reader with one that misses its first `misses` calls after
// the self-test and then names `who`, and starts a proxy over it whose self-test succeeded.
func startCountingLookup(t *testing.T, holder, who peerid.ID, misses int32) (*Proxy, *int32) {
	t.Helper()
	prevLookup, prevSelf := startLookup, peerid.Self
	t.Cleanup(func() { startLookup, peerid.Self = prevLookup, prevSelf })
	peerid.Self = func() peerid.ID { return holder }
	var calls int32
	var armed atomic.Bool
	startLookup = func(_, _ netip.AddrPort) (peerid.Peer, bool) {
		if !armed.Load() {
			return peerid.Peer{ID: holder, Mine: true}, true // the self-test
		}
		if atomic.AddInt32(&calls, 1) <= misses {
			return peerid.Peer{}, false
		}
		return peerid.Peer{ID: who}, true
	}
	p, err := StartWithDialer(&deepenegress_recordingDialer{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Stop)
	if !p.IdentityAvailable() {
		t.Fatal("the self-test should have passed")
	}
	armed.Store(true)
	return p, &calls
}

func TestGateOneMissThenAHitAdmitsTheOwner(t *testing.T) {
	p, calls := startCountingLookup(t, "u:1000", "u:1000", 1)
	p.SetAccess(Access{Mode: ShareOwner, Secret: testSecret})
	if got := exchange(t, p.Addr(), []byte{5, 1, 0}); !bytes.Equal(got, []byte{5, 0}) {
		t.Fatalf("a lookup that missed once and then found the holder refused it: % x", got)
	}
	if n := atomic.LoadInt32(calls); n != 2 {
		t.Fatalf("lookups = %d, want 2 (the miss and its one retry)", n)
	}
	if busy, miss, untrusted := p.UnidentifiedPeers(); busy+miss+untrusted != 0 {
		t.Fatalf("a retried hit was counted unidentified: %d %d %d", busy, miss, untrusted)
	}
}

func TestGateAPersistentMissIsRetriedOnceThenRefusedAsNoSocket(t *testing.T) {
	p, calls := startCountingLookup(t, "u:1000", "u:1000", 1<<30)
	f := &gateFixture{p: p}
	f.arm(Access{Mode: ShareOwner, Secret: testSecret})
	if got := exchange(t, p.Addr(), []byte{5, 1, 0}); !bytes.Equal(got, []byte{5, 0xFF}) {
		t.Fatalf("a client the kernel never named was admitted on no-auth: % x", got)
	}
	if n := atomic.LoadInt32(calls); n != 2 {
		t.Fatalf("lookups = %d, want exactly 2: one retry, never a loop", n)
	}
	text := f.waitLog(t, "named no socket")
	if !strings.Contains(text, "named no socket") {
		t.Fatalf("the refusal does not say the kernel found no socket: %q", text)
	}
	if busy, miss, untrusted := p.UnidentifiedPeers(); busy != 0 || miss != 1 || untrusted != 0 {
		t.Fatalf("unidentified = busy %d, miss %d, untrusted %d; want 0, 1, 0", busy, miss, untrusted)
	}
}

func TestGateAMissedStrangerIsStillAStranger(t *testing.T) {
	p, _ := startCountingLookup(t, "u:1000", "u:1001", 1)
	p.SetAccess(Access{Mode: ShareOwner, Secret: testSecret})
	if got := exchange(t, p.Addr(), []byte{5, 1, 0}); !bytes.Equal(got, []byte{5, 0xFF}) {
		t.Fatalf("the retry admitted another user: % x", got)
	}
}

func TestSelfTestThatMissesOnceThenSeesTheHolderTrustsTheReader(t *testing.T) {
	prevLookup, prevSelf := startLookup, peerid.Self
	t.Cleanup(func() { startLookup, peerid.Self = prevLookup, prevSelf })
	peerid.Self = func() peerid.ID { return "u:1000" }
	var calls int32
	startLookup = func(_, _ netip.AddrPort) (peerid.Peer, bool) {
		if atomic.AddInt32(&calls, 1) == 1 {
			return peerid.Peer{}, false // a busy kernel at startup
		}
		return peerid.Peer{ID: "u:1000", Mine: true}, true
	}
	p, err := StartWithDialer(&deepenegress_recordingDialer{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	if !p.IdentityAvailable() {
		t.Fatal("one transient miss at startup left the forwarder unable to name its own user")
	}
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Fatalf("self-test lookups = %d, want 2", n)
	}
}

func TestSelfTestThatAlwaysMissesGivesUpAfterItsTriesAndSaysSo(t *testing.T) {
	f := newGateFixture(t, "u:1000")
	f.p.Stop()
	prevLookup := startLookup
	t.Cleanup(func() { startLookup = prevLookup })
	var calls int32
	startLookup = func(_, _ netip.AddrPort) (peerid.Peer, bool) {
		atomic.AddInt32(&calls, 1)
		return peerid.Peer{}, false
	}
	p, err := StartWithDialer(f.dialer, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Stop)
	if p.IdentityAvailable() {
		t.Fatal("a reader that never names anyone was trusted")
	}
	if n := atomic.LoadInt32(&calls); n != selfTestTries {
		t.Fatalf("self-test lookups = %d, want %d", n, selfTestTries)
	}
	f.p = p
	f.arm(Access{Mode: ShareOwner, Secret: testSecret})
	if got := exchange(t, p.Addr(), []byte{5, 1, 0}); !bytes.Equal(got, []byte{5, 0xFF}) {
		t.Fatalf("an untrusted reader admitted a no-auth client: % x", got)
	}
	if log := f.waitLog(t, "self-test"); !strings.Contains(log, "identity self-test failed") {
		t.Fatalf("the refusal does not name the failed self-test: %q", log)
	}
	if busy, miss, untrusted := p.UnidentifiedPeers(); busy != 0 || miss != 0 || untrusted != 1 {
		t.Fatalf("unidentified = busy %d, miss %d, untrusted %d; want 0, 0, 1", busy, miss, untrusted)
	}
}

func TestSelfTestThatNamesTheWrongUserIsNotRetried(t *testing.T) {
	prevLookup, prevSelf := startLookup, peerid.Self
	t.Cleanup(func() { startLookup, peerid.Self = prevLookup, prevSelf })
	peerid.Self = func() peerid.ID { return "u:1000" }
	var calls int32
	startLookup = func(_, _ netip.AddrPort) (peerid.Peer, bool) {
		atomic.AddInt32(&calls, 1)
		return peerid.Peer{ID: "u:4242"}, true
	}
	p, err := StartWithDialer(&deepenegress_recordingDialer{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	if p.IdentityAvailable() {
		t.Fatal("a reader that named the wrong user was trusted")
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("self-test lookups = %d, want 1: a wrong answer is an answer, not a miss", n)
	}
}

// tupleConn is an accepted connection as classify sees one: two addresses.
type tupleConn struct {
	net.Conn
	client, server netip.AddrPort
}

func (c tupleConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.client) }
func (c tupleConn) LocalAddr() net.Addr  { return net.TCPAddrFromAddrPort(c.server) }

// TestGateAClientOnASelfTestPortIsLookedUp: the kernel hands a self-test dial's port to a later
// client of the same forwarder, on Linux after a second. That client is the holder's own and was
// refused unasked for thirty seconds, because the tuple still stood for the self-test.
func TestGateAClientOnASelfTestPortIsLookedUp(t *testing.T) {
	selfDial := netip.MustParseAddrPort("127.0.0.1:1") // no port the kernel hands out
	for _, tc := range []struct {
		name string
		// the self-test's dial, recorded and served in either order
		serve func(t *testing.T, p *Proxy, classify func() peerClass)
	}{
		{"recorded, then served", func(t *testing.T, p *Proxy, classify func() peerClass) {
			p.gate.noteSelfConn(selfDial)
			if got := classify(); got != peerUnknown {
				t.Fatalf("the self-test's own dial read as class %d, want %d", got, peerUnknown)
			}
		}},
		{"served, then recorded", func(t *testing.T, p *Proxy, classify func() peerClass) {
			p.gate.mu.Lock()
			p.gate.selfTesting, p.gate.identityOK = true, false
			p.gate.mu.Unlock()
			if got := classify(); got != peerUnknownUntrusted {
				t.Fatalf("a client during the self-test read as class %d, want %d", got, peerUnknownUntrusted)
			}
			p.gate.noteSelfConn(selfDial)
			p.gate.mu.Lock()
			p.gate.selfTesting, p.gate.identityOK = false, true
			p.gate.mu.Unlock()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, calls := startCountingLookup(t, "u:1000", "u:1000", 0)
			conn := tupleConn{client: selfDial, server: netip.MustParseAddrPort(p.Addr())}
			classify := func() peerClass {
				c, _ := p.classify(conn, Access{Mode: ShareOwner})
				return c
			}
			tc.serve(t, p, classify)
			if n := atomic.LoadInt32(calls); n != 0 {
				t.Fatalf("the self-test's own dial was looked up %d times", n)
			}
			if busy, miss, untrusted := p.UnidentifiedPeers(); busy+miss+untrusted != 0 {
				t.Fatalf("the self-test's own dial was counted: %d %d %d", busy, miss, untrusted)
			}
			if got := classify(); got != peerOwner {
				t.Fatalf("the holder's client on the self-test's old port read as class %d, want the owner (%d)", got, peerOwner)
			}
		})
	}
}

func TestPeerClassUnknownReasons(t *testing.T) {
	cases := []struct {
		c       peerClass
		unknown bool
		trusted bool
		why     string
	}{
		{peerOther, false, false, ""},
		{peerOwner, false, true, ""},
		{peerListed, false, true, ""},
		{peerUnknown, true, false, "named no socket"},
		{peerUnknownBusy, true, false, "stayed busy for " + lookupWait.String()},
		{peerUnknownUntrusted, true, false, "self-test failed"},
	}
	for _, tc := range cases {
		if tc.c.unknown() != tc.unknown || tc.c.trusted() != tc.trusted {
			t.Errorf("class %d: unknown %v trusted %v, want %v %v", tc.c, tc.c.unknown(), tc.c.trusted(), tc.unknown, tc.trusted)
		}
		if tc.why != "" && !strings.Contains(tc.c.unknownWhy(), tc.why) {
			t.Errorf("class %d: why %q lacks %q", tc.c, tc.c.unknownWhy(), tc.why)
		}
	}
}
