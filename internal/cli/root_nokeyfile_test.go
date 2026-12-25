// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// A command that needs a key, run with WHISPER_NO_KEY_FILE set and no key in the
// environment, fails closed with the one line that names the switch, even though a key file
// sits at the path it would otherwise read.
func TestResolveClientNoKeyFileFailsClosed(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("owner-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WHISPER_API_KEY", "")
	t.Setenv("WHISPER_KEY", "")
	t.Setenv(client.NoKeyFileEnv, "1")
	oldKey, oldBearer := g.key, g.bearer
	g.key, g.bearer = "", ""
	t.Cleanup(func() { g.key, g.bearer = oldKey, oldBearer })

	_, err := resolveClientFrom(true, true, keyFile)
	if err == nil {
		t.Fatal("expected a fail-closed error with the switch on and no env key")
	}
	if err.Error() != client.NoKeyFileDetail {
		t.Fatalf("error should be the switch's one line, got %q", err.Error())
	}

	// A keyless command still runs: no key needed, no error.
	if _, err := resolveClientFrom(false, true, keyFile); err != nil {
		t.Fatalf("a keyless command must still run with the switch on: %v", err)
	}
}

// With the switch off the no-key guidance is the usual one, unchanged.
func TestNoKeyProblemSwitchOff(t *testing.T) {
	t.Setenv(client.NoKeyFileEnv, "")
	if d := noKeyProblem().Detail; !strings.Contains(d, "whisper login") || strings.Contains(d, client.NoKeyFileEnv) {
		t.Fatalf("switch-off guidance changed: %q", d)
	}
}

// Bare `whisper` with the switch set and no key names the switch and stops, on a terminal or
// not, and never starts a sign-in, even with a key file in the home it would have read.
func TestGuidedNoKeyFileSwitchNamesItAndNeverSignsIn(t *testing.T) {
	home := deepencli_hermeticEnv(t)
	if err := client.SaveKey(filepath.Join(home, ".config", "whisper", "key"), "whisper_live_owner"); err != nil {
		t.Fatal(err)
	}
	t.Setenv(client.NoKeyFileEnv, "1")
	deepencli_globals(t, globalFlags{})
	savedLogin := guidedLogin
	guidedLogin = func() error { t.Error("a sign-in was started with the switch set"); return nil }
	t.Cleanup(func() { guidedLogin = savedLogin })

	for _, tty := range []bool{true, false} {
		var said strings.Builder
		err := runGuided(guidedOptions{tty: tty}, guidedIO{out: io.Discard, err: &said})
		if err == nil || err.Error() != client.NoKeyFileDetail {
			t.Fatalf("tty=%v: want the switch's one line, got %v", tty, err)
		}
		if said.String() != "" {
			t.Fatalf("tty=%v: nothing may be printed before the refusal, got %q", tty, said.String())
		}
	}

	// The whole command: the line on stderr, and exit code 1.
	deepencli_pipeStdin(t, "")
	savedArgs := os.Args
	os.Args = []string{"whisper"}
	t.Cleanup(func() { os.Args = savedArgs })
	code := 0
	_, stderr := captureStd(t, func() { code = Execute() })
	if code != 1 || strings.TrimSpace(stderr) != "whisper: "+client.NoKeyFileDetail {
		t.Fatalf("bare whisper: exit %d, stderr %q", code, stderr)
	}

	// A key in the environment is still the way in.
	t.Setenv("WHISPER_API_KEY", "whisper_live_env")
	c, err := guidedClient(guidedOptions{tty: true}, guidedIO{out: io.Discard, err: io.Discard})
	if err != nil || c.Credential().Value != "whisper_live_env" {
		t.Fatalf("the environment's key must still be used: %v", err)
	}
}

// config says the key file is not read, so a key_source of none beside a key file explains
// itself. Without the switch the row is absent.
func TestConfigNamesTheNoKeyFileSwitch(t *testing.T) {
	deepencli_hermeticEnv(t)
	config := func(jsonOut bool) string {
		t.Helper()
		deepencli_globals(t, globalFlags{jsonOut: jsonOut})
		stdout, _ := captureStd(t, func() {
			if err := deepencli_exec(t, newConfigCmd()); err != nil {
				t.Errorf("config: %v", err)
			}
		})
		return stdout
	}

	if out := config(true) + config(false); strings.Contains(out, "key_file_read") {
		t.Fatalf("without the switch the row is absent: %q", out)
	}

	t.Setenv(client.NoKeyFileEnv, "yes")
	var cfg map[string]any
	if err := json.Unmarshal([]byte(config(true)), &cfg); err != nil {
		t.Fatalf("config --json: %v", err)
	}
	if v, ok := cfg["key_file_read"]; !ok || v != false {
		t.Fatalf("key_file_read must be false with the switch set: %v", cfg)
	}
	if out := config(false); !strings.Contains(out, "key_file_read") || !strings.Contains(out, client.NoKeyFileEnv+" is set") {
		t.Fatalf("the table must name the switch: %q", out)
	}
}
