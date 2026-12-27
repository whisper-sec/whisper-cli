// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// countKeyFileReads swaps the key-file read for one that counts, so a test can prove the
// file was never opened rather than infer it from the result.
func countKeyFileReads(t *testing.T) *int {
	t.Helper()
	n := 0
	orig := readKeyFileFn
	readKeyFileFn = func(p string) ([]byte, error) {
		n++
		return orig(p)
	}
	t.Cleanup(func() { readKeyFileFn = orig })
	return &n
}

func writeKeyFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, []byte("owner-key-from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The switch on and no key in the environment fails closed. The file is never
// opened, the prompt never runs, and the result is no credential, not the file's key.
func TestNoKeyFileSwitchOnNoEnvFailsClosed(t *testing.T) {
	clearKeyEnv(t)
	t.Setenv(NoKeyFileEnv, "1")
	reads := countKeyFileReads(t)
	prompted := false
	c, err := ResolveCredential(KeyLadderOptions{
		KeyFile: writeKeyFile(t), AllowEnv: true, AllowFile: true,
		Prompt: func() (string, error) { prompted = true; return "typed", nil },
	})
	if err != nil {
		t.Fatalf("a keyless result is not an error (keyless commands must still run): %v", err)
	}
	if !c.IsZero() || c.Source != SourceNone {
		t.Fatalf("switch on must yield no credential, got source %q", c.Source)
	}
	if *reads != 0 {
		t.Fatalf("the key file was opened %d time(s) with the switch on", *reads)
	}
	if prompted {
		t.Fatal("the prompt ran with the switch on")
	}
}

// The default path is covered too: no KeyFile given means DefaultKeyFile(), and that is
// the one the switch exists to protect.
func TestNoKeyFileSwitchOnDefaultPathNeverRead(t *testing.T) {
	clearKeyEnv(t)
	testenv.HermeticHome(t)
	if err := os.MkdirAll(filepath.Dir(DefaultKeyFile()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(DefaultKeyFile(), []byte("owner-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(NoKeyFileEnv, "true")
	reads := countKeyFileReads(t)
	c, _ := ResolveCredential(KeyLadderOptions{AllowEnv: true, AllowFile: true})
	if !c.IsZero() || *reads != 0 {
		t.Fatalf("default key file reached with the switch on: source %q, reads %d", c.Source, *reads)
	}
}

// The switch on with a key in the environment uses that key; the file is not touched.
func TestNoKeyFileSwitchOnEnvKeyWins(t *testing.T) {
	clearKeyEnv(t)
	t.Setenv(NoKeyFileEnv, "1")
	reads := countKeyFileReads(t)
	for _, name := range []string{"WHISPER_API_KEY", "WHISPER_KEY"} {
		clearKeyEnv(t)
		t.Setenv(name, "from-env")
		c, err := ResolveCredential(KeyLadderOptions{KeyFile: writeKeyFile(t), AllowEnv: true, AllowFile: true})
		if err != nil || c.Value != "from-env" || c.Source != KeySource(name) {
			t.Fatalf("%s should be used with the switch on: %+v err=%v", name, c, err)
		}
	}
	// The flags still win as before.
	c, _ := ResolveCredential(KeyLadderOptions{FlagKey: "from-flag", AllowEnv: true, AllowFile: true})
	if c.Value != "from-flag" || c.Source != SourceFlag {
		t.Fatalf("--key should win with the switch on: %+v", c)
	}
	if *reads != 0 {
		t.Fatalf("the key file was opened %d time(s) with the switch on", *reads)
	}
}

// The switch off (unset, or an explicit false value) behaves exactly as today: the file
// rung is read.
func TestNoKeyFileSwitchOffReadsFile(t *testing.T) {
	for _, v := range []string{"", "0", "false", "FALSE", "no", "off", " Off "} {
		clearKeyEnv(t)
		t.Setenv(NoKeyFileEnv, v)
		if v == "" {
			os.Unsetenv(NoKeyFileEnv)
		}
		reads := countKeyFileReads(t)
		c, err := ResolveCredential(KeyLadderOptions{KeyFile: writeKeyFile(t), AllowEnv: true, AllowFile: true})
		if err != nil || c.Value != "owner-key-from-file" || c.Source != SourceFile || *reads != 1 {
			t.Fatalf("switch %q should leave the file rung on: %+v reads=%d err=%v", v, c, *reads, err)
		}
	}
}

// Liberal in what it accepts, closed on doubt: every value that is not a recognised "off"
// turns the switch on.
func TestKeyFileDisabledValues(t *testing.T) {
	on := []string{"1", "true", "TRUE", "yes", "on", " 1 ", "enabled", "2"}
	off := []string{"", "0", "false", "False", "no", "NO", "off", "  "}
	for _, v := range on {
		t.Setenv(NoKeyFileEnv, v)
		if !KeyFileDisabled() {
			t.Errorf("%q should turn the switch on", v)
		}
	}
	for _, v := range off {
		t.Setenv(NoKeyFileEnv, v)
		if KeyFileDisabled() {
			t.Errorf("%q should leave the switch off", v)
		}
	}
}

// The fail-closed line names the switch and the fix, and is one line.
func TestNoKeyFileDetailWording(t *testing.T) {
	want := "no API key: WHISPER_NO_KEY_FILE is set, so neither the key file nor the keychain is read; set WHISPER_API_KEY"
	if NoKeyFileDetail != want {
		t.Fatalf("detail drifted:\n got %q\nwant %q", NoKeyFileDetail, want)
	}
}

// The login keychain holds the same owner key once `whisper login --keychain` has moved it
// there, so the switch has to keep it out of reach too. The control half proves the stub is
// the rung the ladder reads, so a zero count under the switch means the rung was skipped.
func TestNoKeyFileSwitchOnKeychainNeverRead(t *testing.T) {
	clearKeyEnv(t)
	testenv.HermeticHome(t)
	privilege.SetForTest(t, privilege.None) // a user-reach run, where the keychain rung is live
	reads := stubKeychain(t, "owner-key", nil)
	opts := KeyLadderOptions{AllowEnv: true, AllowFile: true, AllowKeychain: true}

	t.Setenv(NoKeyFileEnv, "")
	if c, err := ResolveCredential(opts); err != nil || c.Source != SourceKeychain || c.Value != "owner-key" || *reads != 1 {
		t.Fatalf("control: switch off must read the stubbed keychain once, got source %q, reads %d, err %v", c.Source, *reads, err)
	}

	*reads = 0
	t.Setenv(NoKeyFileEnv, "1")
	c, err := ResolveCredential(opts)
	if err != nil {
		t.Fatalf("a keyless result is not an error (keyless commands must still run): %v", err)
	}
	if !c.IsZero() || c.Source != SourceNone {
		t.Fatalf("switch on must yield no credential, got source %q", c.Source)
	}
	if *reads != 0 {
		t.Fatalf("the keychain was read %d time(s) with the switch on", *reads)
	}
}

// Every call that needs a key refuses without one before it dials, and while the switch is set
// the refusal points to WHISPER_API_KEY rather than to a sign-in that would not be read.
func TestNoKeyErrorsFollowTheSwitch(t *testing.T) {
	testenv.HermeticHome(t)
	c, ctx := New(Config{}), context.Background()
	calls := map[string]func() error{
		"no API key":                    func() error { _, err := c.Query(ctx, "RETURN 1"); return err },
		"graph queries need an API key": func() error { _, err := c.GraphQuery(ctx, "RETURN 1", nil); return err },
		"flow recipes need an API key":  func() error { return c.RunFlow(ctx, "", "slug", "", nil, nil) },
		"stats need an API key":         func() error { _, err := c.GraphStats(ctx); return err },
		"text2cypher needs an API key":  func() error { _, err := c.Text2Cypher(ctx, "", Text2CypherRequest{}); return err },
	}
	for _, on := range []bool{false, true} {
		advice := "run 'whisper login', set WHISPER_API_KEY, or pass --key-file"
		if on {
			t.Setenv(NoKeyFileEnv, "1")
			advice = "put a key in WHISPER_API_KEY (" + NoKeyFileEnv + " is set)"
		}
		for need, call := range calls {
			var pe *ProblemError
			if err := call(); !errors.As(err, &pe) || pe.Status != 401 || pe.Title != "no key" || pe.Detail != need+" - "+advice {
				t.Errorf("switch %v: want %q, got %v", on, need+" - "+advice, err)
			}
		}
	}
}
