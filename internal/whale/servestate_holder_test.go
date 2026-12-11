// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin

package whale

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// servestate_holder_test.go pins that `funnel off` signals only the process that wrote the serve
// record: a recycled pid is a holder that has gone, and an elevated stop never signals a process
// that belongs to anyone but the record's owner. The targets are real child processes.

// child is a process that would run for a minute, and a channel closed once it has exited.
type child struct {
	pid  int
	done chan struct{}
}

// sleeper starts a child, and kills and reaps it when the test ends.
func sleeper(t *testing.T) child {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skipf("could not start a child process: %v", err)
	}
	c := child{pid: cmd.Process.Pid, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(c.done) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-c.done
	})
	// Start can return before the child has finished its exec, and a record taken in that
	// moment names the test binary, not sleep. A real holder records itself, long after its own
	// exec, so the test waits for the same state.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if id, err := processIdentity(c.pid); err == nil && filepath.Base(id.Exe) == "sleep" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the child %d never finished exec'ing sleep", c.pid)
		}
	}
	return c
}

// exited reports whether the child has exited within a second.
func (c child) exited() bool {
	select {
	case <-c.done:
		return true
	case <-time.After(time.Second):
		return false
	}
}

// recordFor is a funnel record naming pid, carrying pid's real identity.
func recordFor(t *testing.T, pid int) ServeState {
	t.Helper()
	id, err := processIdentity(pid)
	if err != nil {
		t.Fatalf("processIdentity(%d): %v", pid, err)
	}
	return ServeState{Scope: ScopeInternet, Target: "http://127.0.0.1:3000", Port: 443,
		Address: "2a04:2a01:1::5", PID: pid, Since: time.Now(), Exe: id.Exe, Started: id.Start}
}

func elevatedForTest(t *testing.T, v bool) {
	t.Helper()
	if v {
		privilege.SetForTest(t, privilege.Root)
	} else {
		privilege.SetForTest(t, privilege.None)
	}
}

func TestTheHolderRecordsWhoItIs(t *testing.T) {
	dir := t.TempDir()
	st := liveState()
	if err := WriteServeState(dir, st); err != nil {
		t.Fatal(err)
	}
	got, ok := ReadServeStateRaw(dir)
	self, _ := processIdentity(os.Getpid())
	if !ok || got.Started == "" || got.Started != self.Start || got.Exe != self.Exe {
		t.Fatalf("the record carries exe %q started %q, want this process' %q %q", got.Exe, got.Started, self.Exe, self.Start)
	}
}

func TestOffStopsTheHolderThatWroteTheRecord(t *testing.T) {
	for _, elevated := range []bool{false, true} {
		t.Run("elevated="+strconv.FormatBool(elevated), func(t *testing.T) {
			elevatedForTest(t, elevated)
			dir := t.TempDir()
			child := sleeper(t)
			if err := WriteServeState(dir, recordFor(t, child.pid)); err != nil {
				t.Fatal(err)
			}
			_, running, err := StopServeState(dir)
			if err != nil || !running {
				t.Fatalf("off: running=%v err=%v", running, err)
			}
			if !child.exited() {
				t.Fatal("the holder that wrote the record was not stopped")
			}
		})
	}
}

// A pid whose start time no longer matches is a different process: it is never signalled, and
// the record, which describes nothing any more, is cleared.
func TestOffNeverSignalsARecycledPid(t *testing.T) {
	for _, elevated := range []bool{false, true} {
		t.Run("elevated="+strconv.FormatBool(elevated), func(t *testing.T) {
			elevatedForTest(t, elevated)
			dir := t.TempDir()
			child := sleeper(t)
			st := recordFor(t, child.pid)
			st.Started = "1"
			if err := WriteServeState(dir, st); err != nil {
				t.Fatal(err)
			}
			if _, running, err := StopServeState(dir); err != nil || running {
				t.Fatalf("off on a recycled pid: running=%v err=%v, want a quiet clean-up", running, err)
			}
			if child.exited() {
				t.Fatal("a process that did not write the record was signalled")
			}
			if _, ok := ReadServeStateRaw(dir); ok {
				t.Fatal("the stale record survived")
			}
		})
	}
}

// Elevated, a record that cannot say which process wrote it is refused unless the record file is
// provably the caller's own, and a record naming another account's process is refused: nothing is
// signalled, the record stays, and the error says what to do.
func TestElevatedOffSignalsOnlyTheRecordOwnersHolder(t *testing.T) {
	self := strconv.Itoa(os.Getuid())
	t.Run("no identity in a record the caller cannot prove is its own", func(t *testing.T) {
		child := sleeper(t)
		st := recordFor(t, child.pid)
		st.Exe, st.Started = "", ""
		_, err := holderCheck(st, self, true, false)
		if err == nil || !strings.Contains(err.Error(), "without sudo or elevation") {
			t.Fatalf("holderCheck = %v, want a refusal that names the remedy", err)
		}
	})
	t.Run("no identity in the caller's own record", func(t *testing.T) {
		// A record from a release that wrote no identity, in a file the caller owns, naming the
		// caller's own process: the funnel the caller started, stopped as before.
		elevatedForTest(t, true)
		dir := t.TempDir()
		child := sleeper(t)
		st := recordFor(t, child.pid)
		st.Exe, st.Started = "", ""
		if err := WriteServeState(dir, st); err != nil {
			t.Fatal(err)
		}
		if _, running, err := StopServeState(dir); err != nil || !running {
			t.Fatalf("off: running=%v err=%v", running, err)
		}
		if !child.exited() {
			t.Fatal("the caller's own holder was not stopped")
		}
	})
	t.Run("another account's process", func(t *testing.T) {
		st := recordFor(t, os.Getpid())
		owner := strconv.Itoa(os.Getuid() + 1)
		for _, own := range []bool{false, true} {
			if _, err := holderCheck(st, owner, true, own); err == nil {
				t.Fatal("an elevated stop accepted a process that belongs to another account than the record")
			}
		}
		st.Exe, st.Started = "", ""
		if _, err := holderCheck(st, owner, true, true); err == nil {
			t.Fatal("an elevated stop accepted another account's process named in a record without identity")
		}
		if stale, err := holderCheck(recordFor(t, os.Getpid()), self, true, false); err != nil || stale {
			t.Fatalf("the record owner's own holder: stale=%v err=%v", stale, err)
		}
	})
}

// Run as real root, a record a user owns names a root process with its true identity copied in:
// `off` under a sudo that kept the user's HOME refuses and leaves the process running.
func TestRealRootOffNeverSignalsAProcessTheRecordOwnerDoesNotOwn(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs real root; TestElevatedOffSignalsOnlyTheRecordOwnersHolder covers the rule unprivileged")
	}
	dir := t.TempDir()
	child := sleeper(t) // root's
	if err := WriteServeState(dir, recordFor(t, child.pid)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, dir + "/whale", serveStateFile(dir)} {
		if err := os.Lchown(p, 65534, 65534); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err := StopServeState(dir)
	if err == nil {
		t.Fatal("a root off signalled a root process named in a record another account owns")
	}
	if child.exited() {
		t.Fatal("the root process was signalled")
	}
}
