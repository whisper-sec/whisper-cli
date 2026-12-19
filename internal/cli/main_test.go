// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/enforce"
	"github.com/whisper-sec/whisper-cli/internal/keychain"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// TestMain gives the whole suite a scratch home and refuses to run unless every per-user
// location (HOME, the XDG base directories, what os.UserHomeDir and os.UserConfigDir return)
// is inside it. A test that does not call testenv.HermeticHome itself then reads and writes a
// scratch directory, never the developer's real ~/.config/whisper.
//
// It lives in this file, which every copy of the source carries. It used to sit in a file the
// public copy leaves out, so `go test ./...` on that copy ran with the real home and wrote a
// fixture address into the real saved agent file, and a test project root into a real projects
// file. Files the public copy leaves out add their own setup through testMainBefore.
//
// The machine-wide session registry is pointed at a scratch directory too. It is not under
// any home: it is /run/whisper/sessions, and a root holder writes its record THERE first. Run as
// root, every test that held a session through stubSessionsDir wrote into the host's real registry,
// so a later test read the earlier ones' records (35 failures in the root suite's first run), and on
// a box with a real daemon the suite would have written beside its records. Unprivileged, the same
// default let a test read a real daemon's records. stubSessionsDir gives each test a fresh one, and
// the run fails if anything is left in this run-wide directory at the end: a record there is a test
// that held a session without its own registry, which is the leak this closes.
//
// Run as root, the rest of the machine-wide state a command writes goes elsewhere as well: the agents'
// lock files and the containment's records to testenv.RootRunStateDir (enforce.RedirectRunState, in
// place of /run/whisper), and the sensor's rollup and the system sensor's watch dir and spool under it
// too (in place of /var/lib/whisper and /var/lib/whisper-sensor), through testMainRunState.
// Without it, every root run left lock files for its fixture addresses and a rollup beside a real
// daemon's. A run that ends leaving containment records or lock holders there fails, since what
// they name was not undone.
func TestMain(m *testing.M) {
	// A suite started under sudo (the CI root legs, a developer's `sudo go test`) would otherwise
	// hand every test the invoker's sudo identity, and the code reads it: a --user service under a
	// sudo is refused, a sudo login is adopted, a session is granted to SUDO_UID. Each test that
	// models a sudo sets these itself, so the suite starts as a plain root shell or a plain login.
	for _, k := range []string{"SUDO_USER", "SUDO_UID", "SUDO_GID", "SUDO_COMMAND", "SUDO_HOME", "PKEXEC_UID"} {
		_ = os.Unsetenv(k)
	}
	// No test reads the developer's or the CI runner's real login keychain: a test that
	// wants a keychain key stubs it itself (keychainStub).
	_ = client.SetKeychainReaderForTest(func() (string, error) { return "", keychain.ErrNotFound }) // for the whole binary
	// Nor does any test write to or delete from it: a test that wants a keychain stands in
	// its own (useMemKeychain, or the darwin test's throwaway keychain).
	keychainSupported = func() bool { return false }
	machine, err := os.MkdirTemp("", "whisper-cli-machine-sessions-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "TestMain: refusing to run: no scratch machine registry:", err)
		os.Exit(1)
	}
	machineSessionsDirFn = func() string { return filepath.Join(machine, "sessions") }
	for _, f := range testMainMachine {
		f(machine)
	}
	runState, err := testenv.RootRunState()
	if err != nil {
		fmt.Fprintln(os.Stderr, "TestMain: refusing to run: no scratch run state for a root run:", err)
		os.Exit(1)
	}
	if runState != "" {
		enforce.RedirectRunState(runState)
		for _, f := range testMainRunState {
			f(runState)
		}
	}
	code := testenv.Main(m, func() {
		for _, f := range testMainBefore {
			f()
		}
	})
	if left, _ := os.ReadDir(filepath.Join(machine, "sessions")); len(left) > 0 && code == 0 {
		names := make([]string, 0, len(left))
		for _, e := range left {
			names = append(names, e.Name())
		}
		fmt.Fprintf(os.Stderr, "TestMain: a test wrote the run-wide machine registry instead of its own (stubSessionsDir): %v\n", names)
		code = 1
	}
	_ = os.RemoveAll(machine)
	if left := testenv.RunStateLeft(runState); len(left) > 0 && code == 0 {
		fmt.Fprintf(os.Stderr, "TestMain: a test left containment records or lock holders behind, so what they name was not undone: %v\n", left)
		code = 1
	}
	os.Exit(code)
}

// testMainBefore is setup a file adds from its init, run before the scratch home is made.
var testMainBefore []func()

// testMainRunState is setup a file adds from its init for a root run: each hook gets the scratch
// run-state directory, before any test runs. The sensor's seams live in files the public copy
// leaves out, so the sensor test file registers its redirect here instead of this file naming them.
var testMainRunState []func(runState string)

// testMainMachine is setup a file adds from its init for every run: each hook gets the run-wide
// scratch machine directory, which is removed when the run ends. A seam that lives in a file the
// public copy leaves out is redirected here, so this file never names it.
var testMainMachine []func(machine string)
