// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package testenv

import (
	"strings"
	"testing"
	"time"
)

// scan is one pass over n bytes, passes times: the unit the cases below build linear and quadratic work from.
func scan(b []byte, passes int) (sum int) {
	for range passes {
		for _, c := range b {
			sum += int(c)
		}
	}
	return sum
}

var sink int

// The helper every converted growth test leans on has to fail on quadratic work and pass linear work, or those tests
// say nothing.
func TestGrowthPassesLinearWorkAndFailsAPlantedQuadratic(t *testing.T) {
	const small, large = 4_000, 32_000
	if err := Growth(small, large, func(n int) func() {
		b := make([]byte, n)
		return func() { sink += scan(b, 2_000) }
	}); err != nil {
		t.Errorf("linear work: %v", err)
	}
	err := Growth(small, large, func(n int) func() {
		b := make([]byte, n)
		return func() { sink += scan(b, n/4) }
	})
	if err == nil || !strings.Contains(err.Error(), "grows faster than its input") {
		t.Errorf("a planted quadratic passed: %v", err)
	}
}

func TestCostRatioReadsHowMuchMoreTheWorkCosts(t *testing.T) {
	b := make([]byte, 64_000)
	one := func() { sink += scan(b, 100) }
	if r := CostRatio(one, func() { sink += scan(b, 1_000) }); r < 4 || r > 25 {
		t.Errorf("ten times the work reads as %.1f times the cost", r)
	}
}

// The same call twice: with its bound it returns while the stub holds, and with the bound gone the guard ends it.
func TestTheHangGuardEndsACallWhoseBoundIsGone(t *testing.T) {
	never := make(chan struct{})
	hung := make(chan string, 1)
	wait := func(bound <-chan time.Time) string {
		select {
		case <-never:
			return "answered"
		case <-bound:
			return "bounded"
		case msg := <-hung:
			return msg
		}
	}
	HangGuard(t)
	if got := wait(time.After(10 * time.Millisecond)); got != "bounded" {
		t.Fatalf("a bounded wait came back as %q", got)
	}
	guardAfter(t, 20*time.Millisecond, func(msg string) { hung <- msg })
	if got := wait(nil); !strings.Contains(got, "did not end the call") {
		t.Fatalf("a wait with no bound came back as %q", got)
	}
}

func TestTheHangGuardIsGoneWithItsTest(t *testing.T) {
	fired := make(chan string, 1)
	t.Run("ends first", func(t *testing.T) { guardAfter(t, 50*time.Millisecond, func(msg string) { fired <- msg }) })
	select {
	case msg := <-fired:
		t.Fatalf("a test that had ended was still guarded: %s", msg)
	case <-time.After(200 * time.Millisecond):
	}
}
