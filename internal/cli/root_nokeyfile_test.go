// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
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
