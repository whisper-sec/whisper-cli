// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"testing"
	"time"
)

// The monotonic clock stops while the host is suspended, so the monitor finds a suspend as the wall clock
// moving on further than the monotonic one across a tick.

var suspendT0 = time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

func TestSuspendWatch_FirstReadingIsNeverASleep(t *testing.T) {
	var w suspendWatch
	if got := w.slept(suspendT0, suspendT0); got != 0 {
		t.Fatalf("first reading: slept %v, want 0", got)
	}
}

func TestSuspendWatch_ASleepIsTheGapBetweenTheTwoClocks(t *testing.T) {
	var w suspendWatch
	w.slept(suspendT0, suspendT0)
	// One tick of 2 s on the monotonic clock, 2 s plus a 40-minute sleep on the wall clock.
	got := w.slept(suspendT0.Add(2*time.Second+40*time.Minute), suspendT0.Add(2*time.Second))
	if got != 40*time.Minute {
		t.Fatalf("slept %v, want 40m", got)
	}
	// The next tick, both clocks on by 2 s: awake again.
	if got := w.slept(suspendT0.Add(4*time.Second+40*time.Minute), suspendT0.Add(4*time.Second)); got != 0 {
		t.Fatalf("the tick after waking: slept %v, want 0", got)
	}
}

func TestSuspendWatch_AStallMovesBothClocksAndIsNotASleep(t *testing.T) {
	var w suspendWatch
	w.slept(suspendT0, suspendT0)
	// A process descheduled for a minute: both clocks moved on by it.
	if got := w.slept(suspendT0.Add(time.Minute), suspendT0.Add(time.Minute)); got != 0 {
		t.Fatalf("a stall read as a sleep of %v", got)
	}
}

func TestSuspendWatch_AWallStepBelowTheFloorIsNotASleep(t *testing.T) {
	var w suspendWatch
	w.slept(suspendT0, suspendT0)
	if got := w.slept(suspendT0.Add(2*time.Second+suspendMin-time.Millisecond), suspendT0.Add(2*time.Second)); got != 0 {
		t.Fatalf("a %v wall step read as a sleep of %v", suspendMin-time.Millisecond, got)
	}
	if got := w.slept(suspendT0.Add(4*time.Second+2*suspendMin), suspendT0.Add(4*time.Second)); got == 0 {
		t.Fatal("a gap past the floor was not read as a sleep")
	}
}

func TestSuspendWatch_AWallStepBackIsNotASleep(t *testing.T) {
	var w suspendWatch
	w.slept(suspendT0, suspendT0)
	if got := w.slept(suspendT0.Add(-time.Hour), suspendT0.Add(2*time.Second)); got != 0 {
		t.Fatalf("the wall clock stepping back read as a sleep of %v", got)
	}
}

func TestSuspendWatch_ProductionReadingsOfOneInstantAreNoGap(t *testing.T) {
	var w suspendWatch
	n := time.Now()
	w.slept(n.Round(0), n)
	m := n.Add(3 * time.Second) // Add keeps the monotonic reading, as a later time.Now would carry one
	if got := w.slept(m.Round(0), m); got != 0 {
		t.Fatalf("an awake tick read as a sleep of %v", got)
	}
}

func TestAgeDirectEvidence_MovesEveryStampBackAndLeavesNeverAlone(t *testing.T) {
	seen := suspendT0
	d := &directPeer{lastSeen: seen, provenAt: seen, armedAt: seen, txAt: seen, demotedAt: seen.Add(-time.Hour)}
	idle := &directPeer{}
	tun := &Tunnel{direct: map[string]*directPeer{"a": d, "b": idle}}
	tun.ageDirectEvidence(30 * time.Minute)
	want := seen.Add(-30 * time.Minute)
	for name, got := range map[string]time.Time{
		"lastSeen": d.lastSeen, "provenAt": d.provenAt, "armedAt": d.armedAt, "txAt": d.txAt,
	} {
		if !got.Equal(want) {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	if !d.demotedAt.Equal(seen.Add(-time.Hour)) {
		t.Errorf("demotedAt moved to %v: a peer withdrawn before the sleep would promote on proof from before it", d.demotedAt)
	}
	if !idle.lastSeen.IsZero() || !idle.provenAt.IsZero() || !idle.armedAt.IsZero() || !idle.txAt.IsZero() {
		t.Errorf("a peer never seen got a stamp: %+v", idle)
	}
	tun.ageDirectEvidence(0)
	if !d.lastSeen.Equal(want) {
		t.Error("a zero sleep moved the evidence")
	}
}

// TestMonitor_ADirectPathWhoseFarEndLetGoDuringASleepIsWithdrawnOnWaking drives the real pair: a goes direct, the
// host sleeps past the dead window (aged evidence), and the first pass after waking withdraws the path, where before
// the evidence was aged it stayed routed for up to another dead window into a far end that had let go.
func TestMonitor_ADirectPathWhoseFarEndLetGoDuringASleepIsWithdrawnOnWaking(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device monitor test in -short")
	}
	t.Parallel()
	heavy(t)
	p, read := directIdlePair(t)
	p.a.tun.mu.Lock()
	dead := orDur(p.a.tun.directDead, directDeadAfter)
	p.a.tun.mu.Unlock()

	p.a.tun.ageDirectEvidence(dead + time.Second)
	p.a.tun.directPass(time.Now(), read) // the same read, nothing new from b: b let go while a slept
	if got := p.a.tun.PathTo(p.b.addr); got != "relayed" {
		t.Fatalf("a still routes direct to b after sleeping past the dead window: %s (%s)", got, p.describe(t))
	}
}
