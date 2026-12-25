// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package testenv

import (
	"fmt"
	"math"
	"slices"
	"testing"
	"time"
)

// A time limit in seconds measures the machine as much as the code: a busy build host fails it with nothing wrong.
// The helpers here compare two pieces of work timed on the same machine moments apart, so load slows both alike and
// only the code can move the ratio.

// growthExponent is where Growth draws its line: linear work grows as size to the 1, quadratic work as size to the 2.
const growthExponent = 1.6

// timingRounds is how many times each comparison is taken; the median is judged, so a stall in one or two is not read.
const timingRounds = 5

// CostRatio returns how many times longer work takes than control: the median of several rounds, each timing control
// before and after work.
func CostRatio(control, work func()) float64 {
	rs := make([]float64, timingRounds)
	for i := range rs {
		before := timed(control)
		w := timed(work)
		after := timed(control)
		rs[i] = float64(w) / math.Max(1, float64(before+after)/2)
	}
	slices.Sort(rs)
	return rs[len(rs)/2]
}

// Growth fails when the time of at(large) over that of at(small) grows faster than size to the 1.6, which linear and
// n log n work stay well under and quadratic work does not. at prepares the input of one size, untimed, and returns
// the work to time. The sizes should be about eight apart, and the small one worth at least a few milliseconds.
func Growth(small, large int, at func(n int) func()) error {
	ratio := CostRatio(at(small), at(large))
	if limit := math.Pow(float64(large)/float64(small), growthExponent); ratio > limit {
		return fmt.Errorf("the work grows faster than its input: size %d costs %.1f times size %d, over %.1f",
			large, ratio, small, limit)
	}
	return nil
}

func timed(f func()) time.Duration {
	start := time.Now()
	f()
	return time.Since(start)
}

// hangLimit is how long HangGuard lets a test run: far past anything a loaded machine makes of working code.
const hangLimit = 2 * time.Minute

// HangGuard ends the test binary, with every goroutine's stack, if the test is still running two minutes from now.
//
// It is for a test that a call comes back although what it talks to never answers. How long the call took says as much
// about the machine as about the code, so that is not judged: the stub is made to hold until the test is over, and any
// other timer that could end the call is set further off than this guard. Then only the bound under test can bring the
// call back, and without it the test ends here. Where a default shorter than the guard would end the call too, the test
// also asserts the value that was configured.
func HangGuard(t testing.TB) {
	t.Helper()
	guardAfter(t, hangLimit, func(msg string) { panic(msg) })
}

func guardAfter(t testing.TB, limit time.Duration, hung func(string)) {
	name := t.Name()
	timer := time.AfterFunc(limit, func() {
		hung(fmt.Sprintf("%s was still running after %s: the bound it is about did not end the call", name, limit))
	})
	t.Cleanup(func() { timer.Stop() })
}
