// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin || linux

package cli

import (
	"os/exec"
	"os/signal"
	"slices"
	"syscall"
	"testing"
	"time"
)

// The child lets this process's output go, so a test never waits for it.
var longChild = []string{"/bin/sh", "-c", "exec sleep 20 >/dev/null 2>&1"}

// ignoredAtStart is read before any test runs: a signal.Notify in one clears what signal.Ignored
// says here, while a child still inherits the ignore.
var ignoredAtStart = map[syscall.Signal]bool{
	syscall.SIGINT: signal.Ignored(syscall.SIGINT), syscall.SIGTERM: signal.Ignored(syscall.SIGTERM),
	syscall.SIGHUP: signal.Ignored(syscall.SIGHUP),
}

func init() {
	fleetStopWays["enforced, before the agent runs"] = func() {
		s := armEnforceSignals()
		<-s.ctx.Done()
		s.stop()
	}
	waysThatWait = append(waysThatWait, "enforced, before the agent runs")
	fleetStopWays["nohup"] = func() {
		whaleFleetNames.stops.stop()
		signal.Ignore(syscall.SIGHUP)
		whaleFleetNames.stops.start(whaleFleetNames.stopped)
		time.Sleep(20 * time.Second)
	}
}

func TestAStopSignalNeverLeavesTheRoute(t *testing.T) {
	for way := range fleetStopWays {
		for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
			t.Run(way+"/"+sig.String(), func(t *testing.T) {
				if ignoredAtStart[sig] {
					t.Skipf("this run was started with %v ignored (nohup, or a background job), and so is its child", sig)
				}
				t.Parallel()
				state, down := stopOne(t, way, nil, func(c *exec.Cmd) {
					if way == "nohup" { // the hangup is ignored, whatever else comes ends it
						time.Sleep(300 * time.Millisecond)
						_ = c.Process.Signal(syscall.SIGHUP)
						time.Sleep(300 * time.Millisecond)
						if sig == syscall.SIGHUP {
							_ = c.Process.Signal(syscall.SIGTERM)
							return
						}
					}
					_ = c.Process.Signal(sig)
				})
				if !down {
					t.Error("the process is gone and its route is still there")
				}
				want := sig
				if way == "nohup" && sig == syscall.SIGHUP {
					want = syscall.SIGTERM
				}
				ws := state.Sys().(syscall.WaitStatus)
				if slices.Contains(waysThatWait, way) {
					if ws.ExitStatus() != ownExit {
						t.Errorf("it waits for its own stop and ended as %v", state)
					}
				} else if !ws.Signaled() || ws.Signal() != want {
					t.Errorf("ended as %v, want the signal's own effect (%v)", state, want)
				}
			})
		}
	}
}
