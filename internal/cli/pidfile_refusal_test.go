// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/projcfg"
	"github.com/whisper-sec/whisper-cli/internal/secfile"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// pidfile_refusal_test.go: a pidfile the CLI declines to write is said, once, with the path and the
// reason, and the refusal itself is unchanged. The spawn's refusal rides on the --ensure verdict,
// the daemon's lands in its session record, and `whisper status` names it from any shell.

func TestPidfileRefusalNamesThePathAndTheReasonOnce(t *testing.T) {
	path := filepath.Join("proj", ".whisper", "connect.pid")
	same := &os.PathError{Op: "open", Path: path, Err: secfile.ErrSymlinkRefused}
	if got, want := pidfileRefusal(path, same), "not writing the pidfile: "+path+": "+secfile.ErrSymlinkRefused.Error(); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// The refusal names a component above the leaf: that component is the useful part.
	dir := filepath.Join("proj", ".whisper")
	above := &os.PathError{Op: "mkdir", Path: dir, Err: secfile.ErrSymlinkRefused}
	if got := pidfileRefusal(path, above); !strings.Contains(got, path+": "+dir+": ") {
		t.Fatalf("a refusal above the leaf must name where it was refused: %q", got)
	}
	if got := pidfileRefusal(path, errors.New("disk full")); got != "not writing the pidfile: "+path+": disk full" {
		t.Fatalf("a plain error keeps its words: %q", got)
	}
}

// ensureHarness gives runEnsure a project with an agent and a stubbed ensureDaemon that reports
// the given spawn refusal, and returns the project paths.
func ensureHarness(t *testing.T, refusal string, derr error) projcfg.Paths {
	t.Helper()
	pickHarness(t)
	p := projcfg.PathsFor(t.TempDir())
	if err := projcfg.Save(p, projcfg.Config{Tier: "socks5", Port: 41080, Agent: "2a04:2a01:9::abcd"}); err != nil {
		t.Fatal(err)
	}
	saved := ensureDaemon
	ensureDaemon = func(projcfg.Paths, projcfg.Config) (int, bool, error) {
		spawnPIDFileRefused = refusal
		return 41080, false, derr
	}
	t.Cleanup(func() { ensureDaemon = saved; spawnPIDFileRefused = "" })
	return p
}

func TestEnsureVerdictCarriesARefusedPidfile(t *testing.T) {
	note := "not writing the pidfile: /p/.whisper/connect.pid: " + secfile.ErrSymlinkRefused.Error()
	p := ensureHarness(t, note, nil)
	_, stderr := captureStd(t, func() {
		if err := runEnsure(p.ConfigFile, 0); err != nil {
			t.Errorf("runEnsure: %v", err)
		}
	})
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	if len(lines) != 1 {
		t.Fatalf("want the refusal folded into the one verdict line, got %q", stderr)
	}
	if !strings.HasPrefix(lines[0], "whisper: connection up on 127.0.0.1:41080; ") || !strings.HasSuffix(lines[0], note) {
		t.Fatalf("verdict %q does not carry %q", lines[0], note)
	}
}

func TestEnsureVerdictCarriesARefusedPidfileEvenWhenQuiet(t *testing.T) {
	note := "not writing the pidfile: /p/.whisper/connect.pid: refused"
	p := ensureHarness(t, note, nil)
	g.quiet = true
	_, stderr := captureStd(t, func() { _ = runEnsure(p.ConfigFile, 0) })
	if !strings.Contains(stderr, note) {
		t.Fatalf("--quiet keeps the calm line quiet, never a refusal: %q", stderr)
	}
}

func TestEnsureFailureCarriesARefusedPidfile(t *testing.T) {
	note := "not writing the pidfile: /p/.whisper/connect.pid: refused"
	p := ensureHarness(t, note, &client.ProblemError{Status: 504, Detail: "not verified"})
	err := runEnsure(p.ConfigFile, 0)
	var pe *client.ProblemError
	if !errors.As(err, &pe) || pe.Status != 504 || pe.Detail != "not verified; "+note {
		t.Fatalf("want the 504 with the refusal folded in, got %#v", err)
	}
}

func TestEnsureVerdictIsUnchangedWhenThePidfileWasWritten(t *testing.T) {
	p := ensureHarness(t, "", nil)
	_, stderr := captureStd(t, func() {
		if err := runEnsure(p.ConfigFile, 0); err != nil {
			t.Errorf("runEnsure: %v", err)
		}
	})
	if stderr != "whisper: connection up on 127.0.0.1:41080\n" {
		t.Fatalf("a normal run prints the verdict and nothing more, got %q", stderr)
	}
}

// The daemon's own refusal, recorded in its session record, wins over the spawn's: it is the
// authoritative write, made by the process that holds the session.
func TestEnsureVerdictPrefersTheDaemonsRecordedRefusal(t *testing.T) {
	p := ensureHarness(t, "the spawn's", nil)
	sess := ownedSession("2a04:2a01:9::abcd", "socks5h://127.0.0.1:41080", "socks5")
	writeSessionRecord(sess)
	if !updateOwnRecord(sess.recordPath, func(r *sessionRecord) { r.PIDFileRefused = "the daemon's" }) {
		t.Fatal("could not mark the record")
	}
	_, stderr := captureStd(t, func() { _ = runEnsure(p.ConfigFile, 0) })
	if !strings.Contains(stderr, "the daemon's") || strings.Contains(stderr, "the spawn's") {
		t.Fatalf("want the daemon's refusal, got %q", stderr)
	}
}

func TestStatusNamesARefusedPidfile(t *testing.T) {
	stubSessionsDir(t)
	stubProbe(t, true, nil)
	sess := ownedSession("2a04:2a01:9::abcd", "socks5h://127.0.0.1:41080", "socks5")
	writeSessionRecord(sess)
	note := "not writing the pidfile: /p/.whisper/connect.pid: refused"
	if !updateOwnRecord(sess.recordPath, func(r *sessionRecord) { r.PIDFileRefused = note }) {
		t.Fatal("could not mark the record")
	}

	st := statusJSON(t)
	s := st["sessions"].([]any)[0].(map[string]any)
	if s["pidfile_refused"] != note {
		t.Fatalf("status --json must carry the refusal, got %v", s)
	}

	deepencli_globals(t, globalFlags{})
	stdout, _ := captureStd(t, func() {
		if err := deepencli_exec(t, newStatusCmd(), "--agent-file", filepath.Join(t.TempDir(), "absent")); err != nil {
			t.Errorf("status: %v", err)
		}
	})
	if !strings.Contains(stdout, "pidfile") || !strings.Contains(stdout, note) {
		t.Fatalf("the status table must name the refusal:\n%s", stdout)
	}
}

func TestStatusSaysNothingAboutAPidfileThatWasWritten(t *testing.T) {
	stubSessionsDir(t)
	stubProbe(t, true, nil)
	writeSessionRecord(ownedSession("2a04:2a01:9::abcd", "socks5h://127.0.0.1:41080", "socks5"))
	st := statusJSON(t)
	if _, present := st["sessions"].([]any)[0].(map[string]any)["pidfile_refused"]; present {
		t.Fatalf("no refusal, no field: %v", st)
	}
}

// TestRunConnectDaemonRecordsARefusedPidfile drives the daemon's own order of events: the pidfile
// write is refused, the daemon says so on its log line, and the record the hold writes from the
// session carries it, so `whisper status` can name it.
func TestRunConnectDaemonRecordsARefusedPidfile(t *testing.T) {
	stubSessionsDir(t)
	shrinkDaemonBackoff(t, 0)
	srv := recordingServer(t, []agentChoice{{name: "scout", addr: "2a04:2a01:9::abcd"}}, nil)
	defer srv.Close()
	deepencli_globals(t, globalFlags{controlURL: srv.URL, key: "whisper_live_test", quiet: true, timeout: 5 * time.Second})
	stubVerifyEgress(t, func(int) error { return nil })
	var logged []string
	savedLog := daemonLogf
	daemonLogf = func(format string, a ...any) { logged = append(logged, fmt.Sprintf(format, a...)) }
	t.Cleanup(func() { daemonLogf = savedLog })
	var rec sessionRecord
	var recOK bool
	savedHold := holdDaemonUntilSignal
	holdDaemonUntilSignal = func(_ projcfg.Paths, sess *egressSession, _ <-chan struct{}) {
		writeSessionRecord(sess)
		rec, recOK = readOwnRecord(sess.recordPath)
		sess.Stop()
	}
	t.Cleanup(func() { holdDaemonUntilSignal = savedHold })

	var p projcfg.Paths
	var err error
	testenv.NumberedPort(t, func(port int) error {
		logged, recOK = nil, false
		p = projcfg.PathsFor(t.TempDir())
		// .whisper is a plain file, so the pidfile under it cannot be written by anyone.
		if werr := os.WriteFile(p.WhisperDir, nil, 0o600); werr != nil {
			t.Fatal(werr)
		}
		err = runConnectDaemon(p, projcfg.Config{Port: port, Agent: "2a04:2a01:9::abcd", Tier: "socks5"}, false, nil)
		if lost := pinnedPortLost(err); lost != nil {
			return lost
		}
		if err == nil && !recOK {
			return fmt.Errorf("%w: the daemon held nothing on %d", testenv.ErrPortTaken, port)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("runConnectDaemon: %v", err)
	}
	want := "not writing the pidfile: " + p.PIDFile + ": "
	if !strings.HasPrefix(rec.PIDFileRefused, want) {
		t.Fatalf("the record must carry the refusal, got %q", rec.PIDFileRefused)
	}
	said := false
	for _, l := range logged {
		said = said || strings.Contains(l, want)
	}
	if !said {
		t.Fatalf("the daemon must say it on its log line, logged %q", logged)
	}
}

// TestSupervisorKeepsTheRefusalAcrossARenewalAndAnOutage: a fresh session's record and the
// outage record both still carry the refusal the first session recorded.
func TestSupervisorKeepsTheRefusalAcrossARenewalAndAnOutage(t *testing.T) {
	stubSessionsDir(t)
	first := ownedSession("2a04:2a01:9::abcd", "socks5h://127.0.0.1:41080", "wireguard")
	first.pidfileRefused = "not writing the pidfile: /p/.whisper/connect.pid: refused"
	writeSessionRecord(first)
	s := newSessionSupervisor(first, func(string, ...any) {})

	fresh := ownedSession("2a04:2a01:9::abcd", "socks5h://127.0.0.1:41080", "wireguard")
	s.adopt(fresh, time.Now())
	if rec, ok := readOwnRecord(fresh.recordPath); !ok || rec.PIDFileRefused != first.pidfileRefused {
		t.Fatalf("a renewal dropped the refusal: %+v (%v)", rec, ok)
	}

	s.sess = nil // a fresh bring-up failed: the outage record is written from the supervisor
	s.publishHolder(tunnelDown, "", time.Now())
	if rec, ok := readOwnRecord(s.recordPath); !ok || rec.PIDFileRefused != first.pidfileRefused {
		t.Fatalf("the outage record dropped the refusal: %+v (%v)", rec, ok)
	}
}

// TestEnsureNoteIgnoresADeadOrForeignRecord: a crashed daemon's record, and a live one serving
// another agent on the same port, put nothing in this project's verdict.
func TestEnsureNoteIgnoresADeadOrForeignRecord(t *testing.T) {
	stubSessionsDir(t)
	other := ownedSession("2a04:2a01:9::beef", "socks5h://127.0.0.1:41080", "socks5")
	other.pidfileRefused = "not writing the pidfile: /other/.whisper/connect.pid: refused"
	writeSessionRecord(other)
	if got := ensurePIDFileNote(41080, "2a04:2a01:9::abcd"); got != "" {
		t.Fatalf("another agent's refusal leaked into this verdict: %q", got)
	}
	if got := ensurePIDFileNote(41080, "2a04:2a01:9:0::beef"); got != other.pidfileRefused {
		t.Fatalf("the same agent, spelt differently, is the same session: %q", got)
	}
	if !updateOwnRecord(other.recordPath, func(r *sessionRecord) { r.PID = deadPID(t) }) {
		t.Fatal("could not mark the record")
	}
	if got := ensurePIDFileNote(41080, "2a04:2a01:9::beef"); got != "" {
		t.Fatalf("a dead holder's refusal must not count: %q", got)
	}
}

func TestEnsureFailureOfAnotherKindStillCarriesTheRefusal(t *testing.T) {
	note := "not writing the pidfile: /p/.whisper/connect.pid: refused"
	boom := errors.New("spawn failed")
	p := ensureHarness(t, note, boom)
	err := runEnsure(p.ConfigFile, 0)
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), note) {
		t.Fatalf("want the original error with the refusal, got %v", err)
	}
}

// deadPID is the pid of a process that has exited and been reaped: this test binary run with no
// test selected, which exits at once on every platform. The pid is pinned until the test ends
// (pinPID), so a busy host cannot hand it to a new process and turn "dead" into "alive".
func deadPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	if err := cmd.Start(); err != nil {
		t.Fatalf("could not start a short-lived process: %v", err)
	}
	pinPID(t, cmd.Process.Pid)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the short-lived process failed: %v", err)
	}
	return cmd.Process.Pid
}
