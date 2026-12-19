// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin

package cli

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/keychain"
)

// TestDarwinKeychain_LoginFallsBackToTheKeyFile drives `whisper login --keychain` against the
// real /usr/bin/security with a throwaway keychain it cannot write (read-only on disk, never the
// login keychain): the key must land in the key file, quickly, and the run must say so (I1).
func TestDarwinKeychain_LoginFallsBackToTheKeyFile(t *testing.T) {
	if _, err := os.Stat(keychain.SecurityTool); err != nil {
		t.Skipf("no %s: %v", keychain.SecurityTool, err)
	}
	dir := t.TempDir()
	kc := filepath.Join(dir, "whisper-test.keychain-db")
	sec := func(args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, keychain.SecurityTool, args...).CombinedOutput(); err != nil {
			t.Fatalf("security %s: %v %s", args[0], err, out)
		}
	}
	sec("create-keychain", "-p", "whisper-throwaway", kc)
	t.Cleanup(func() { _ = exec.Command(keychain.SecurityTool, "delete-keychain", kc).Run() })
	sec("unlock-keychain", "-p", "whisper-throwaway", kc)
	// Unwritable on disk: the one failure the tool reports without wanting a dialog.
	if err := os.Chmod(kc, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755); _ = os.Chmod(kc, 0o644) })

	srv := listingServer(t)
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	restore := withGlobals(t, keyFile, srv.URL, func() (string, error) { return "", nil })
	defer restore()
	g.jsonOut = true
	savedSup, savedItem := keychainSupported, loginKeychain
	keychainSupported = func() bool { return true }
	loginKeychain = func() keychain.Item {
		it := keychain.Default()
		it.Service, it.Keychain = keychain.Service+".test", kc
		return it
	}
	t.Cleanup(func() { keychainSupported, loginKeychain = savedSup, savedItem })

	start := time.Now()
	out, err := runLogin(t, "--keychain", "whisper_live_darwinfallback")
	if err != nil {
		t.Fatalf("login --keychain with an unwritable keychain = %v, want a degraded success", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("macOS assumption failed: a keychain made read-only on disk fails a write fast with no dialog; the fallback took %v", d)
	}
	if b, err := os.ReadFile(keyFile); err != nil || !strings.Contains(string(b), "whisper_live_darwinfallback") {
		t.Fatalf("key file = %q, %v; want the key kept there", b, err)
	}
	evs := events(t, out)
	if last := evs[len(evs)-1]; last.Store != "key-file" || last.Warning != "keychain_unavailable" {
		t.Fatalf("last event = %+v, want key-file with the keychain_unavailable warning", last)
	}
}
