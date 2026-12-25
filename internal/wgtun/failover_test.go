// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// fakeBox is a fake WireGuard device with one box peer at a time, over a fake clock. A node
// that is alive answers a handshake one RTT after it is asked and answers data the same tick;
// a dead one answers nothing. Nothing here touches a real interface.
type fakeBox struct {
	now     time.Time
	rtt     time.Duration
	alive   map[Node]bool
	active  Node
	hs      time.Time
	asked   time.Time // when the outstanding handshake was asked for; zero when none
	rx, tx  uint64
	readErr bool
	calls   []Node // every Handshake call, in order
	firstHS map[Node]time.Time
}

func newFakeBox(start Node, alive ...Node) *fakeBox {
	b := &fakeBox{now: time.Unix(1_800_000_000, 0), rtt: 40 * time.Millisecond,
		alive: map[Node]bool{}, active: start, firstHS: map[Node]time.Time{}}
	for _, n := range alive {
		b.alive[n] = true
	}
	b.hs = b.now.Add(-30 * time.Second) // an established session
	return b
}

func (b *fakeBox) settle() {
	if !b.asked.IsZero() && b.alive[b.active] && !b.now.Before(b.asked.Add(b.rtt)) {
		b.hs, b.asked = b.asked.Add(b.rtt), time.Time{}
		if _, ok := b.firstHS[b.active]; !ok {
			b.firstHS[b.active] = b.hs
		}
	}
}

func (b *fakeBox) Sample(n Node) (FailoverSample, bool) {
	if b.readErr {
		return FailoverSample{}, false
	}
	b.settle()
	if n != b.active {
		return FailoverSample{}, true
	}
	return FailoverSample{Handshake: b.hs, Rx: b.rx, Tx: b.tx}, true
}

func (b *fakeBox) Handshake(n Node) error {
	b.calls = append(b.calls, n)
	b.active, b.hs, b.rx, b.tx = n, time.Time{}, 0, 0
	b.asked = b.now
	b.tx += 148 // the initiation
	return nil
}

// send is the agent sending one data packet of n payload bytes; a live box replies to it.
func (b *fakeBox) send(n uint64) {
	b.tx += 32 + (n+15)/16*16
	if b.alive[b.active] && !b.hs.IsZero() {
		b.rx += 32 + 48
	}
}

func (b *fakeBox) keepalive() { b.tx += 32 }

var (
	nodeA = Node{Endpoint: "[2001:db8::a]:51826", ServerPublicKeyHex: strings.Repeat("a", 64)}
	nodeB = Node{Endpoint: "[2001:db8::b]:51826", ServerPublicKeyHex: strings.Repeat("b", 64)}
	nodeC = Node{Endpoint: "[2001:db8::c]:51826", ServerPublicKeyHex: strings.Repeat("c", 64)}
)

// run ticks the failover once a second for d, calling each before every tick.
func run(f *Failover, b *fakeBox, d time.Duration, each func(i int)) {
	for i := 0; time.Duration(i)*FailoverEvery < d; i++ {
		b.now = b.now.Add(FailoverEvery)
		if each != nil {
			each(i)
		}
		f.Step(b.now, b)
	}
}

func TestFailoverSingleNodeNeverActs(t *testing.T) {
	b := newFakeBox(nodeA) // dead, and alone
	f := NewFailover([]Node{nodeA}, FailoverOptions{})
	if f.Enabled() {
		t.Fatal("one node has nowhere to go")
	}
	run(f, b, 5*time.Minute, func(int) { b.send(200) })
	if len(b.calls) != 0 || f.Moves() != 0 {
		t.Fatalf("a single-endpoint tunnel is left to the 210 s path; calls %v", b.calls)
	}
}

func TestFailoverHealthyBusyTunnelIsLeftAlone(t *testing.T) {
	b := newFakeBox(nodeA, nodeA, nodeB)
	f := NewFailover([]Node{nodeA, nodeB}, FailoverOptions{})
	run(f, b, 10*time.Minute, func(int) { b.send(500) })
	if len(b.calls) != 0 {
		t.Fatalf("a box that answers is never probed; calls %v", b.calls)
	}
}

func TestFailoverIdleTunnelOnADeadBoxIsLeftToTheDeadPath(t *testing.T) {
	b := newFakeBox(nodeA, nodeB) // A dead
	f := NewFailover([]Node{nodeA, nodeB}, FailoverOptions{})
	run(f, b, 5*time.Minute, func(i int) {
		if i%25 == 0 {
			b.keepalive()
		}
		if i%120 == 0 {
			b.tx += 148 // WireGuard's own re-key initiation
		}
	})
	if len(b.calls) != 0 {
		t.Fatalf("keepalives and initiations are never answered by design and must not read as silence; calls %v", b.calls)
	}
}

// The done-when: a silent box is left for a survivor that has completed its handshake within
// 15 s of the first unanswered packet, with no control-plane call (the fake has none to make).
func TestFailoverSilentBoxMovesToASurvivorWithin15s(t *testing.T) {
	b := newFakeBox(nodeA, nodeA, nodeB)
	var logs []string
	f := NewFailover([]Node{nodeA, nodeB}, FailoverOptions{Logf: func(s string, a ...any) { logs = append(logs, fmt.Sprintf(s, a...)) }})
	run(f, b, 30*time.Second, func(int) { b.send(300) }) // healthy, primed
	delete(b.alive, nodeA)                               // ns1 stops
	died := b.now
	b.now = b.now.Add(300 * time.Millisecond) // the death lands between two ticks
	run(f, b, 20*time.Second, func(int) { b.send(300) })
	if f.Active() != nodeB || f.Moves() != 1 {
		t.Fatalf("active %v after %d moves; want node B after one", f.Active(), f.Moves())
	}
	got, ok := b.firstHS[nodeB]
	if !ok {
		t.Fatal("the survivor never completed a handshake")
	}
	if took := got.Sub(died); took > 15*time.Second {
		t.Fatalf("survivor handshake %s after the box went silent; the bar is 15 s", took)
	} else {
		t.Logf("survivor handshake %s after the box went silent", took)
	}
	if len(b.calls) != 2 || b.calls[0] != nodeA || b.calls[1] != nodeB {
		t.Fatalf("want one probe of A then the move to B, got %v", b.calls)
	}
	if len(logs) != 1 || strings.Contains(logs[0], nodeB.ServerPublicKeyHex) {
		t.Fatalf("one move line and never a key: %q", logs)
	}
	// After the move the tunnel carries again, so nothing else happens.
	run(f, b, 2*time.Minute, func(int) { b.send(300) })
	if f.Moves() != 1 || len(b.calls) != 2 {
		t.Fatalf("a carrying survivor is kept; calls %v", b.calls)
	}
}

func TestFailoverAnsweredProbeStaysAndIsSpaced(t *testing.T) {
	b := newFakeBox(nodeA, nodeA, nodeB)
	f := NewFailover([]Node{nodeA, nodeB}, FailoverOptions{})
	// A one-way upload: the box is alive but nothing it sends back counts as a reply here.
	run(f, b, 60*time.Second, func(int) { b.tx += 32 + 1024 })
	if f.Moves() != 0 {
		t.Fatal("a box that answers its probe is kept")
	}
	if n := len(b.calls); n < 2 || n > 4 {
		t.Fatalf("a one-way flow costs one handshake per ProbeEvery (20 s), not per tick: %d in 60 s", n)
	}
	for _, c := range b.calls {
		if c != nodeA {
			t.Fatalf("probes go to the active node only: %v", b.calls)
		}
	}
}

func TestFailoverPassesOverDeadNodesToTheThird(t *testing.T) {
	b := newFakeBox(nodeA, nodeC) // A and B dead
	f := NewFailover([]Node{nodeA, nodeB, nodeC}, FailoverOptions{})
	run(f, b, 3*time.Second, nil)
	start := b.now
	run(f, b, 30*time.Second, func(int) { b.send(100) })
	if f.Active() != nodeC || f.Moves() != 2 {
		t.Fatalf("active %v after %d moves; want C after two", f.Active(), f.Moves())
	}
	if took := b.firstHS[nodeC].Sub(start); took > 20*time.Second {
		t.Fatalf("two dead nodes cost one ProbeWait each: %s", took)
	}
}

func TestFailoverAllDeadKeepsTryingAtAHandshakeRate(t *testing.T) {
	b := newFakeBox(nodeA)
	f := NewFailover([]Node{nodeA, nodeB}, FailoverOptions{})
	run(f, b, 3*time.Second, nil)
	run(f, b, 2*time.Minute, func(int) { b.send(100) })
	if f.Moves() < 10 {
		t.Fatalf("with nothing answering it keeps cycling: %d moves", f.Moves())
	}
	if len(b.calls) > 2*60/5+2 {
		t.Fatalf("no more than one handshake per ProbeWait: %d in 2 min", len(b.calls))
	}
}

func TestFailoverUnreadableDeviceDoesNothing(t *testing.T) {
	b := newFakeBox(nodeA, nodeB)
	b.readErr = true
	f := NewFailover([]Node{nodeA, nodeB}, FailoverOptions{})
	run(f, b, time.Minute, func(int) { b.send(100) })
	if len(b.calls) != 0 {
		t.Fatal("a read that failed is no evidence of anything")
	}
}

func TestFailoverFollowRepointsWithoutTouchingTheDevice(t *testing.T) {
	b := newFakeBox(nodeB, nodeB)
	f := NewFailover([]Node{nodeA, nodeB}, FailoverOptions{})
	f.Follow(nodeB)
	if f.Active() != nodeB {
		t.Fatal("Follow selects the node")
	}
	f.Follow(nodeC)
	if f.Active() != nodeC || len(f.nodes) != 3 {
		t.Fatal("a node outside the list is added")
	}
	f.Follow(Node{})
	if f.Active() != nodeC {
		t.Fatal("an invalid node is ignored")
	}
	if len(b.calls) != 0 {
		t.Fatal("Follow never drives the device")
	}
	var nilF *Failover
	nilF.Follow(nodeA)
	if nilF.Enabled() || nilF.Moves() != 0 || nilF.Active() != (Node{}) {
		t.Fatal("a nil failover is off")
	}
}

type errBox struct{ *fakeBox }

func (e errBox) Handshake(n Node) error { _ = e.fakeBox.Handshake(n); return errors.New("refused") }

func TestFailoverHandshakeErrorIsLoggedNotFatal(t *testing.T) {
	b := newFakeBox(nodeA, nodeB)
	var logs int
	f := NewFailover([]Node{nodeA, nodeB}, FailoverOptions{Logf: func(string, ...any) { logs++ }})
	e := errBox{b}
	for i := 0; i < 20; i++ {
		b.now = b.now.Add(time.Second)
		b.send(100)
		f.Step(b.now, e)
	}
	if logs == 0 || f.Moves() == 0 {
		t.Fatalf("logs %d moves %d", logs, f.Moves())
	}
}

// A tunnel already called dead sends nothing, so Step never acts; Rotate walks every node.
func TestFailoverRotateWalksEveryNodeWithNoTraffic(t *testing.T) {
	b := newFakeBox(nodeA, nodeC) // A and B dead
	f := NewFailover([]Node{nodeA, nodeB, nodeC}, FailoverOptions{})
	run(f, b, time.Minute, nil)
	if len(b.calls) != 0 {
		t.Fatalf("with no traffic Step has nothing to act on; calls %v", b.calls)
	}
	for i, want := range []Node{nodeB, nodeC, nodeA, nodeB} {
		if n, ok := f.Rotate(b); !ok || n != want || f.Active() != want || b.active != want {
			t.Fatalf("rotation %d went to %v (%v), want %v", i, n, ok, want)
		}
	}
	// On the live node the handshake completes, and Step carries on from there without a move.
	f.Rotate(b)
	moves := f.Moves()
	run(f, b, time.Minute, func(int) { b.send(300) })
	if f.Active() != nodeC || f.Moves() != moves {
		t.Fatalf("the live node is kept once it answers: active %v, %d moves after", f.Active(), f.Moves()-moves)
	}
}

func TestFailoverRotateSingleNodeAndNilDoNothing(t *testing.T) {
	b := newFakeBox(nodeA)
	if _, ok := NewFailover([]Node{nodeA}, FailoverOptions{}).Rotate(b); ok || len(b.calls) != 0 {
		t.Fatalf("one node has nowhere to rotate to; calls %v", b.calls)
	}
	var nilF *Failover
	if _, ok := nilF.Rotate(b); ok {
		t.Fatal("a nil failover is off")
	}
}

func TestFailoverRotateGoesOnPastANodeTheDeviceRefused(t *testing.T) {
	b := newFakeBox(nodeA, nodeC)
	var logs []string
	f := NewFailover([]Node{nodeA, nodeB, nodeC}, FailoverOptions{Logf: func(s string, a ...any) { logs = append(logs, fmt.Sprintf(s, a...)) }})
	f.Rotate(errBox{b})
	f.Rotate(b)
	if f.Active() != nodeC || len(logs) != 1 || strings.Contains(logs[0], nodeB.ServerPublicKeyHex) {
		t.Fatalf("active %v, logs %q", f.Active(), logs)
	}
}

func TestDataBytes(t *testing.T) {
	for _, c := range []struct {
		sent uint64
		data bool
	}{
		{0, false}, {32, false}, {148, false}, {92, false}, {180, false}, {184, false}, {124, false},
		{80, true}, {112, true}, {32 + 80, true}, {148 + 80, true}, {92 + 112, true}, {1500, true}, {7, true},
	} {
		if got := dataBytes(c.sent) > 0; got != c.data {
			t.Errorf("dataBytes(%d) data=%v, want %v", c.sent, got, c.data)
		}
	}
}
