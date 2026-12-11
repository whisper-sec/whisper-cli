// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/projcfg"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// daemonStopForTest is the daemon's stop for a test that drives a hold directly: taken now, as
// runConnectDaemon takes it, with the signal half stubbed so the test binary keeps its own SIGINT.
func daemonStopForTest(t *testing.T) <-chan struct{} {
	t.Helper()
	stubDaemonStopSignals(t)
	stop, release := watchDaemonStop(nil)
	t.Cleanup(release)
	return stop
}

// stubDaemonStopSignals replaces the daemon's SIGINT/SIGTERM subscription with a channel the test
// can send on.
func stubDaemonStopSignals(t *testing.T) chan os.Signal {
	t.Helper()
	sig := make(chan os.Signal, 1)
	prev := daemonStopSignals
	daemonStopSignals = func() (<-chan os.Signal, func()) { return sig, func() {} }
	t.Cleanup(func() { daemonStopSignals = prev })
	return sig
}

// lockedLog is a daemon log a test can read while the daemon's stop watcher writes to it.
type lockedLog struct {
	mu   sync.Mutex
	said []string
}

func (l *lockedLog) has(sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.said {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func stubLockedDaemonLog(t *testing.T) *lockedLog {
	t.Helper()
	l := &lockedLog{}
	prev := daemonLogf
	daemonLogf = func(f string, _ ...any) {
		l.mu.Lock()
		l.said = append(l.said, f)
		l.mu.Unlock()
	}
	t.Cleanup(func() { daemonLogf = prev })
	return l
}

// runSupervisedDaemonStoppedMidConnect runs the installed unit's daemon body against a stub control
// plane whose egress verify, which runs INSIDE the first connect attempt, lands the stop and then
// answers verdict. No hold has begun and no record exists when the stop arrives: the window in
// which a released build missed the stop 5 times out of 5. It returns how long the daemon took to
// end after the stop.
func runSupervisedDaemonStoppedMidConnect(t *testing.T, sendStop func(), verdict error) (time.Duration, error) {
	t.Helper()
	stubSessionsDir(t)
	stubMachineDir(t)
	shrinkDaemonBackoff(t, 4)
	srv := recordingServer(t, []agentChoice{{name: "scout", addr: "2a04:2a01:9::abcd"}}, nil)
	defer srv.Close()
	deepencli_globals(t, globalFlags{controlURL: srv.URL, key: "whisper_live_test", quiet: true, timeout: 5 * time.Second})
	// The refused and down holds would wait a minute; the stop must not depend on that.
	prevRefused, prevDown := refusedRetryEvery, downRetryEvery
	t.Cleanup(func() { refusedRetryEvery, downRetryEvery = prevRefused, prevDown })
	refusedRetryEvery, downRetryEvery = time.Minute, time.Minute

	var stoppedAt time.Time
	saved := verifyEgress
	verifyEgress = func(_ context.Context, _ *client.Client, s *egressSession) error {
		if n := len(readSessionRecords()); n != 0 {
			t.Errorf("a record existed before the first connect attempt finished: %d", n)
		}
		stoppedAt = time.Now()
		sendStop()
		if verdict != nil {
			return verdict
		}
		s.verified = true
		return nil
	}
	t.Cleanup(func() { verifyEgress = saved })

	var err error
	var took time.Duration
	testenv.NumberedPort(t, func(port int) error {
		stoppedAt = time.Time{}
		p := projcfg.PathsFor(t.TempDir())
		done := make(chan error, 1)
		go func() {
			done <- runConnectDaemon(p, projcfg.Config{Port: port, Agent: "2a04:2a01:9::abcd", Tier: "socks5"}, true, nil)
		}()
		select {
		case err = <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("the daemon did not end after a stop that landed during its first connect attempt")
		}
		if lost := pinnedPortLost(err); lost != nil {
			return lost
		}
		took = time.Since(stoppedAt)
		return nil
	})
	return took, err
}

// The regression, as measured on a released build: a service stop that lands while the
// daemon is still in its first connect attempt, before any record exists. The attempt succeeds
// (that build logged `serving` after systemd's Stopping), and the daemon must end at once, holding
// nothing and leaving no record, instead of serving on until the 10 s stop grace.
func TestAServiceStopDuringTheFirstConnectAttemptEndsTheDaemon(t *testing.T) {
	stubDaemonStopSignals(t)
	log := stubLockedDaemonLog(t)
	took, err := runSupervisedDaemonStoppedMidConnect(t, stopAllHolds, nil)
	if err != nil {
		t.Fatalf("a stopped daemon ends cleanly: %v", err)
	}
	if took > 5*time.Second {
		t.Fatalf("the daemon took %s to end after the stop; the bar is 5 s", took)
	}
	if n := len(readSessionRecords()); n != 0 {
		t.Fatalf("a daemon stopped before its hold left %d session record(s) behind", n)
	}
	if !log.has("stop received") {
		t.Fatal("the daemon logs no receipt of the stop, so its journal cannot show it saw one")
	}
}

// The stop lands before a refusal comes back. The daemon must not publish a
// refused record and wait its 5 min retry; it ends, with nothing published.
func TestAServiceStopBeforeARefusalComesBackPublishesNothing(t *testing.T) {
	stubDaemonStopSignals(t)
	stubLockedDaemonLog(t)
	took, err := runSupervisedDaemonStoppedMidConnect(t, stopAllHolds,
		&client.ProblemError{Status: 403, Detail: "agent revoked"})
	if err != nil {
		t.Fatalf("a stopped daemon ends cleanly: %v", err)
	}
	if took > 5*time.Second {
		t.Fatalf("the daemon took %s to end after the stop; the bar is 5 s", took)
	}
	if n := len(readSessionRecords()); n != 0 {
		t.Fatalf("a refused record was published after the stop: %d record(s)", n)
	}
}

// The stop lands inside a failing attempt. The daemon must neither back off nor
// publish a down record.
func TestAServiceStopDuringAFailingAttemptPublishesNoDownRecord(t *testing.T) {
	stubDaemonStopSignals(t)
	stubLockedDaemonLog(t)
	took, err := runSupervisedDaemonStoppedMidConnect(t, stopAllHolds,
		&client.ProblemError{Status: 502, Detail: "your traffic isn't going through Whisper yet"})
	if err != nil {
		t.Fatalf("a stopped daemon ends cleanly: %v", err)
	}
	if took > 5*time.Second {
		t.Fatalf("the daemon took %s to end after the stop; the bar is 5 s", took)
	}
	if n := len(readSessionRecords()); n != 0 {
		t.Fatalf("a down record was published after the stop: %d record(s)", n)
	}
}

// On Linux systemd's stop is a SIGTERM, delivered before the runner's Stop is called. A daemon still
// connecting had no subscription to it, so the signal reached nobody in the body. It must now.
func TestASIGTERMDuringTheFirstConnectAttemptEndsTheDaemon(t *testing.T) {
	sig := stubDaemonStopSignals(t)
	stubLockedDaemonLog(t)
	took, err := runSupervisedDaemonStoppedMidConnect(t, func() { sig <- syscall.SIGTERM }, nil)
	if err != nil {
		t.Fatalf("a stopped daemon ends cleanly: %v", err)
	}
	if took > 5*time.Second {
		t.Fatalf("the daemon took %s to end after SIGTERM; the bar is 5 s", took)
	}
	if n := len(readSessionRecords()); n != 0 {
		t.Fatalf("a daemon stopped by SIGTERM before its hold left %d record(s)", n)
	}
}

// The runner's own stop channel reaches a daemon that is still connecting, so a Stop that comes
// right after Start (before the body has even begun) is not lost either.
func TestTheRunnerStopReachesADaemonStillConnecting(t *testing.T) {
	stubDaemonStopSignals(t)
	stubLockedDaemonLog(t)
	asked := make(chan struct{})
	stop, release := watchDaemonStop(asked)
	defer release()
	if stopAsked(stop) {
		t.Fatal("no stop was asked yet")
	}
	close(asked)
	select {
	case <-stop:
	case <-time.After(3 * time.Second):
		t.Fatal("the runner's stop did not reach the daemon's stop")
	}
}

// A stop taken by the daemon survives stopAllHolds swapping in a fresh channel: every later hold
// in the same daemon still sees it, which is what the holds' own late capture got wrong.
func TestTheDaemonStopIsStickyAcrossLaterHolds(t *testing.T) {
	stubSessionsDir(t)
	stubMachineDir(t)
	stubLockedDaemonLog(t)
	stop := daemonStopForTest(t)
	stopAllHolds() // lands before any hold exists
	select {
	case <-stop:
	case <-time.After(3 * time.Second):
		t.Fatal("the daemon's stop did not close")
	}
	prev := refusedRetryEvery
	t.Cleanup(func() { refusedRetryEvery = prev })
	refusedRetryEvery = time.Minute
	start := time.Now()
	if !holdRefused("2a04:2a01:9::1", 41996, &client.ProblemError{Status: 403, Detail: "revoked"}, stop) {
		t.Fatal("a hold that begins after the stop is stopped at once")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("the hold waited %s on a stop that had already landed", time.Since(start))
	}
	if n := len(readSessionRecords()); n != 0 {
		t.Fatalf("a hold begun after the stop published %d record(s)", n)
	}
}

// Releasing the watcher without a stop does not close the stop: a daemon that ends for another
// reason is not mistaken for a stopped one.
func TestReleasingTheDaemonStopIsNotAStop(t *testing.T) {
	stubDaemonStopSignals(t)
	stubLockedDaemonLog(t)
	stop, release := watchDaemonStop(nil)
	release()
	release() // idempotent
	time.Sleep(20 * time.Millisecond)
	if stopAsked(stop) {
		t.Fatal("a released watcher closed the stop")
	}
}

// A call in flight when the stop lands is cancelled then, not at its own timeout.
func TestCtxUntilStopIsCancelledByTheStop(t *testing.T) {
	stop := make(chan struct{})
	cx, cancel := ctxUntilStop(stop)
	defer cancel()
	close(stop)
	select {
	case <-cx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the stop did not cancel the call's context")
	}
}
