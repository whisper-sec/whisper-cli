// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/fleetdns"
)

// Every way a process that serves the names is stopped by a signal, each in a process of its own:
// the route must be gone, and the process must end as it did before.

const ownExit = 7 // what a way that waits for its own stop leaves with

// fleetStopWays are what the process does while it serves. One that waits for the signal itself
// returns when it came.
var fleetStopWays = map[string]func(){
	// connect before its wait begins, and any command that catches nothing
	"nothing waits": func() { time.Sleep(20 * time.Second) },
	// `whisper run` and `whisper whale ssh`: a child in the foreground
	"a child runs": func() { _ = whaleSSHRun(longChild[0], longChild[1:]) },
	"serve":        func() { holdWhaleServe() },
	"daemon": func() {
		stop, release := watchDaemonStop(nil)
		<-stop
		release()
	},
}

var waysThatWait = []string{"serve", "daemon"}

func TestFleetStopHelper(t *testing.T) {
	way := os.Getenv("WHISPER_FLEET_STOP_WAY")
	if way == "" {
		t.Skip("helper process only")
	}
	f := (&fakeFleetPlatform{t: t}).runtime()
	f.stops, f.usual = &stopWatch{}, stopAsUsual
	f.install = func(d []string) []fleetdns.Decision {
		fmt.Println("route up")
		return []fleetdns.Decision{{Domain: d[0], State: fleetdns.StateRouted}}
	}
	f.clear = func() error { fmt.Println("route down"); return nil }
	whaleFleetNames = f
	f.begin()
	f.apply(fleetSnapshotFromRows(peerRead()))
	go func() {
		for slices.Contains(waysThatWait, way) { // ready once it waits for the signal itself
			f.stops.mu.Lock()
			n := f.stops.others[syscall.SIGTERM]
			f.stops.mu.Unlock()
			if n > 0 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if way == "a child runs" {
			time.Sleep(300 * time.Millisecond)
		}
		fmt.Println("ready")
	}()
	fleetStopWays[way]()
	f.end()
	os.Exit(ownExit)
}

// stopOne runs way in a second process, sends it what send sends once it is ready, and returns its
// state and whether the route was down when it had ended.
func stopOne(t *testing.T, way string, prepare func(*exec.Cmd), send func(*exec.Cmd)) (*os.ProcessState, bool) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestFleetStopHelper$")
	cmd.Env = append(os.Environ(), "WHISPER_FLEET_STOP_WAY="+way)
	if prepare != nil {
		prepare(cmd)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var lines []string
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		lines = append(lines, line)
		if line == "ready" {
			send(cmd)
		}
	}
	_ = cmd.Wait()
	up, down := slices.Index(lines, "route up"), len(lines)-1
	for down >= 0 && lines[down] != "route down" {
		down--
	}
	if up < 0 || !slices.Contains(lines, "ready") {
		t.Fatalf("the process never served: %q", lines)
	}
	return cmd.ProcessState, down > up
}
