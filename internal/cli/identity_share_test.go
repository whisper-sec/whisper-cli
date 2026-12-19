// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

func TestBuildIdentityShare_States(t *testing.T) {
	addr := netip.MustParseAddr("2a04:2a01:9::abcd")
	ok := &client.VerifyVerdict{IsWhisperAgent: true, DaneOK: true, FQDN: "mac-1.t1.agents.whisper.online."}

	s := buildIdentityShare(addr, "https://rdap.example/", ok, 200, nil)
	if s.State != panelVerified || s.FQDN != "mac-1.t1.agents.whisper.online" || s.Name != "mac-1" {
		t.Fatalf("verified card = %+v", s)
	}
	if s.VerifyURL != "https://rdap.example/verify-identity/2a04:2a01:9::abcd" {
		t.Fatalf("verify_url = %q", s.VerifyURL)
	}
	if s.Reverse != panelReverseName("2a04:2a01:9::abcd") {
		t.Fatalf("reverse = %q", s.Reverse)
	}
	if !strings.Contains(s.Text, s.VerifyURL) || !strings.Contains(s.Text, "mac-1.t1.agents.whisper.online (2a04:2a01:9::abcd)") {
		t.Fatalf("text = %q", s.Text)
	}

	bad := &client.VerifyVerdict{IsWhisperAgent: true, DaneOK: false, FQDN: "mac-1.t1.agents.whisper.online."}
	if s := buildIdentityShare(addr, "https://rdap.example", bad, 200, nil); s.State != panelUnverified || strings.Contains(s.Text, "is a Whisper agent") {
		t.Fatalf("a failed DANE leg must not read as verified: %+v", s)
	}
	// A check that could not run, or a rejected input, is unknown: never an accusation.
	for _, tc := range []struct {
		status int
		err    error
	}{{0, errors.New("unreachable")}, {400, nil}, {500, nil}, {503, nil}, {429, nil}} {
		s := buildIdentityShare(addr, "https://rdap.example", ok, tc.status, tc.err)
		if s.State != panelUnknown || s.FQDN != "" || !strings.Contains(s.Text, "could not be checked") {
			t.Fatalf("status %d err %v: card = %+v, want unknown", tc.status, tc.err, s)
		}
	}
}

func TestIdentityShare_CommandReadsTheAgentFileAndLinksTheSameCheck(t *testing.T) {
	dir := testenv.HermeticHome(t)
	savedG := g
	t.Cleanup(func() { g = savedG })
	verify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("ip"); got != "2a04:2a01:9::abcd" {
			t.Errorf("verify asked about %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"is_whisper_agent":true,"fqdn":"mac-1.t1.agents.whisper.online.","dane_ok":true}`)
	}))
	defer verify.Close()
	agentFile := filepath.Join(dir, "agent")
	if err := os.WriteFile(agentFile, []byte("2a04:2a01:9::abcd\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := NewRootCommand()
	root.SilenceUsage, root.SilenceErrors = true, true
	root.SetArgs([]string{"identity", "share", "--json", "--verify-url", verify.URL, "--agent-file", agentFile,
		"--key-file", filepath.Join(dir, "no-key")})
	var err error
	out, _ := captureStd(t, func() { err = root.Execute() })
	if err != nil {
		t.Fatalf("identity share: %v", err)
	}
	var s identityShare
	if jerr := json.Unmarshal([]byte(out), &s); jerr != nil {
		t.Fatalf("not JSON: %v (%q)", jerr, out)
	}
	if s.State != panelVerified || s.VerifyURL != verify.URL+"/verify-identity/2a04:2a01:9::abcd" {
		t.Fatalf("card = %+v", s)
	}
}

func TestIdentityShare_NoAgentIsAClearUsageError(t *testing.T) {
	dir := testenv.HermeticHome(t)
	savedG := g
	t.Cleanup(func() { g = savedG })
	root := NewRootCommand()
	root.SilenceUsage, root.SilenceErrors = true, true
	root.SetArgs([]string{"identity", "share", "--agent-file", filepath.Join(dir, "none"), "--key-file", filepath.Join(dir, "no-key")})
	var err error
	captureStd(t, func() { err = root.Execute() })
	if err == nil || !strings.Contains(err.Error(), "whisper connect") {
		t.Fatalf("no agent = %v, want guidance to connect", err)
	}
}
