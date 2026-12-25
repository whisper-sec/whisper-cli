// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/relay"
)

func writeRelayKey(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRelayKey_ReadsBase64AndRefusesWhatItShouldNot(t *testing.T) {
	good := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	if _, err := readRelayKey(writeRelayKey(t, good+"\n", 0o600)); err != nil {
		t.Fatalf("a good key: %v", err)
	}
	if _, err := readRelayKey(writeRelayKey(t, strings.TrimRight(good, "="), 0o600)); err != nil {
		t.Fatalf("an unpadded key: %v", err)
	}
	for name, c := range map[string]string{"short": base64.StdEncoding.EncodeToString(make([]byte, 31)), "not base64": "!!!", "empty": ""} {
		if _, err := readRelayKey(writeRelayKey(t, c, 0o600)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if runtime.GOOS != "windows" {
		if _, err := readRelayKey(writeRelayKey(t, good, 0o644)); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Fatalf("a world-readable key was accepted: %v", err)
		}
	}
	if _, err := readRelayKey(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("a missing key was accepted")
	}
}

// A systemd credential is root's, mode 0440 on screen: the group bits are the mask of the ACL that grants
// the unit's user read (measured on systemd 255 with DynamicUser=yes). readRelayKey takes it there, by path
// or by bare name, and still refuses a credential others can read and a 0440 file anywhere else.
func TestRelayKey_AcceptsASystemdCredential(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd credentials are a Linux thing")
	}
	good := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	credDir := t.TempDir()
	for name, mode := range map[string]os.FileMode{"key": 0o440, "previous_key": 0o400, "open": 0o444} {
		p := filepath.Join(credDir, name)
		if err := os.WriteFile(p, []byte(good+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	for _, p := range []string{filepath.Join(credDir, "key"), "key", "previous_key", filepath.Join(credDir, ".", "key")} {
		if _, err := readRelayKey(p); err != nil {
			t.Errorf("the credential %s: %v", p, err)
		}
	}
	if _, err := readRelayKey("open"); err == nil || !strings.Contains(err.Error(), "readable by others") {
		t.Errorf("a credential others can read was accepted: %v", err)
	}
	if _, err := readRelayKey("missing"); err == nil {
		t.Error("a missing credential was accepted")
	}
	if _, err := readRelayKey(writeRelayKey(t, good, 0o440)); err == nil {
		t.Error("a group-readable key outside the credentials directory was accepted")
	}
}

func TestRelayServe_RefusesAnAdminBindOffLoopbackAndMissingFlags(t *testing.T) {
	key := writeRelayKey(t, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), 0o600)
	for name, args := range map[string][]string{
		"no key":       {"--pair-list", "x"},
		"public admin": {"--relay-key", key, "--pair-list", "x", "--v4-site", "192.0.2.1", "--admin", "0.0.0.0:9466"},
		"bad site":     {"--relay-key", key, "--pair-list", "x", "--v6-site", "nope"},
		"no site":      {"--relay-key", key, "--pair-list", "x"},
	} {
		cmd := newRelayServeCmd()
		cmd.SetArgs(args)
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		if err := cmd.Execute(); err == nil {
			t.Errorf("%s: ran", name)
		}
	}
}

func TestRelayAdmin_HealthAndMetrics(t *testing.T) {
	r, err := relay.New(relay.Config{V4Site: mustAddr("127.0.0.1")}, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	h := relayAdmin(&relay.Server{Relay: r})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a relay that is not serving answered %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{"whale_relay_precommit_forward_dropped_total 0", `whale_relay_drops_total{reason="bad_nonce"} 0`, "whale_relay_pair_list_age_seconds"} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
}
