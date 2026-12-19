// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/idkey"
)

// The identity card reads its fields from `whisper panel status`: the reverse
// name, where the identity key lives, and how old the verify verdict is. These tests pin them.

func TestPanelReverseName(t *testing.T) {
	for in, want := range map[string]string{
		"2a04:2a01::1":     "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.a.2.4.0.a.2.ip6.arpa",
		" 192.0.2.10 ":     "10.2.0.192.in-addr.arpa",
		"::ffff:192.0.2.1": "1.2.0.192.in-addr.arpa",
		"":                 "",
		"not-an-address":   "",
	} {
		if got := panelReverseName(in); got != want {
			t.Errorf("panelReverseName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPanelGradedAge(t *testing.T) {
	now := time.Date(2026, 12, 17, 7, 0, 0, 0, time.UTC)
	at, age := panelGradedAge(now.Add(-90*time.Second).UnixMilli(), now)
	if at != "2026-12-17T06:58:30Z" || age == nil || *age != 90 {
		t.Fatalf("90 s old verdict = %q, %v", at, age)
	}
	if at, age := panelGradedAge(0, now); at != "" || age != nil {
		t.Fatalf("no stamp must give nothing, got %q, %v", at, age)
	}
	if _, age := panelGradedAge(now.Add(time.Minute).UnixMilli(), now); age == nil || *age != 0 {
		t.Fatalf("a stamp ahead of the clock must read as age 0, got %v", age)
	}
}

func TestPanelKeyHomes(t *testing.T) {
	dir := t.TempDir()
	defer idkey.SetIdentityDirForTest(dir)()
	if got := panelKeyHomes(""); got == nil || len(got) != 0 {
		t.Fatalf("no address: keys = %#v, want an empty, non-nil list", got)
	}
	got := panelKeyHomes("2a04:2a01:9::abcd")
	if len(got) != 1 || got[0].Role != "identity" || got[0].Lives != "unknown" || got[0].Where != "" {
		t.Fatalf("no key file: keys = %+v, want identity/unknown with no path", got)
	}
	path := idkey.PathFor("2a04:2a01:9::abcd")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	got = panelKeyHomes("2a04:2a01:9::abcd")
	if len(got) != 1 || got[0].Lives != "file" || got[0].Where != path {
		t.Fatalf("key file present: keys = %+v, want identity/file at %s", got, path)
	}
	for _, h := range got {
		if h.Lives == "enclave" || h.Lives == "secure-enclave" {
			t.Fatal("the card must never claim the Secure Enclave")
		}
	}
}

// The whole document, end to end through the real root: a verified identity whose key file is
// on this host reads back with its reverse name, its key home and a graded age.
func TestPanelStatus_IdentityCardFields(t *testing.T) {
	dir := panelIsolation(t)
	panelStubSensor(t, "running", "")
	stubProbe(t, false, nil)
	idDir := filepath.Join(dir, "identity")
	if err := os.MkdirAll(idDir, 0o700); err != nil {
		t.Fatal(err)
	}
	defer idkey.SetIdentityDirForTest(idDir)()
	const addr = "2a04:2a01:9::abcd"
	if err := os.WriteFile(idkey.PathFor(addr), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	agentFile := filepath.Join(dir, "agent")
	if err := os.WriteFile(agentFile, []byte(addr), 0o600); err != nil {
		t.Fatal(err)
	}
	graded := time.Now().Add(-30 * time.Second).UnixMilli()
	verify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"is_whisper_agent":true,"fqdn":"mac-1.t1.agents.whisper.online.","tenant":"t1","dane_ok":true,"verified_at":%d,"detail":""}`, graded)
	}))
	defer verify.Close()

	doc, raw := panelStatusJSON(t, dir, "--verify-url", verify.URL, "--agent-file", agentFile)

	id := panelSub(t, doc, "identity")
	if id["address"] != addr || id["reverse"] != panelReverseName(addr) {
		t.Fatalf("address/reverse = %v / %v:\n%s", id["address"], id["reverse"], raw)
	}
	keys, ok := id["keys"].([]any)
	if !ok || len(keys) != 1 {
		t.Fatalf("identity.keys = %v, want one entry:\n%s", id["keys"], raw)
	}
	k := keys[0].(map[string]any)
	if k["role"] != "identity" || k["lives"] != "file" || k["where"] != idkey.PathFor(addr) {
		t.Fatalf("key home = %v", k)
	}
	v := panelSub(t, doc, "identity", "verify")
	if v["state"] != panelVerified {
		t.Fatalf("verify = %v:\n%s", v, raw)
	}
	age, ok := v["age_seconds"].(float64)
	if !ok || age < 29 || age > 120 {
		t.Fatalf("age_seconds = %v, want about 30", v["age_seconds"])
	}
	if s, _ := v["graded_at"].(string); s == "" {
		t.Fatal("graded_at missing")
	}
}
