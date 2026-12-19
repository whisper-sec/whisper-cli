// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"encoding/json"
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

func TestGroupLookups_GroupsBySourceNewestFirstAndWordsEachLine(t *testing.T) {
	addr := netip.MustParseAddr("2a04:2a01:9::abcd")
	rows := []client.IdentityLookup{
		{TS: 1000, QType: "PTR", Source: "auth-zone", ClientSrc: "2001:db8:1::/48"},
		{TS: 3000, QType: "TLSA", Source: "auth-zone", ClientSrc: "2001:db8:2::/48"},
		{TS: 2000, QType: "RDAP", Source: "rdap", ClientSrc: "2001:db8:1::/48"},
		{TS: 500, QType: "aaaa", Source: "auth-zone", ClientSrc: ""},
	}
	v := groupLookups(addr, "-7d", rows)
	if len(v.Groups) != 3 {
		t.Fatalf("groups = %+v, want three sources", v.Groups)
	}
	if v.Groups[0].Source != "2001:db8:2::/48" || v.Groups[1].Source != "2001:db8:1::/48" {
		t.Fatalf("groups must be ordered by their newest lookup: %+v", v.Groups)
	}
	g1 := v.Groups[1].Lookups
	if len(g1) != 2 || g1[0].Via != "rdap" || g1[1].RecordType != "PTR" {
		t.Fatalf("second group = %+v, want RDAP then PTR", g1)
	}
	if want := "a resolver at 2001:db8:2::/48 looked up this identity's key record (TLSA)"; v.Groups[0].Lookups[0].Says != want {
		t.Fatalf("says = %q, want %q", v.Groups[0].Lookups[0].Says, want)
	}
	if !strings.Contains(g1[0].Says, "read this identity's registration record (RDAP)") {
		t.Fatalf("rdap line = %q", g1[0].Says)
	}
	if v.Groups[2].Source != "an unrecorded source" || v.Groups[2].Lookups[0].RecordType != "AAAA" {
		t.Fatalf("a row with no source must still show, honestly named: %+v", v.Groups[2])
	}
	if g1[1].Time != "1970-01-01T00:00:01Z" {
		t.Fatalf("time = %q", g1[1].Time)
	}
	if len(v.NotRecorded) == 0 {
		t.Fatal("the view must say what is not recorded")
	}
}

func TestGroupLookups_EmptyFeedIsAnEmptyListNotNull(t *testing.T) {
	v := groupLookups(netip.MustParseAddr("2a04:2a01:9::1"), "", nil)
	b, _ := json.Marshal(v)
	if !strings.Contains(string(b), `"groups":[]`) {
		t.Fatalf("json = %s, want groups as an empty array", b)
	}
}

func TestIdentityLookups_CommandReadsTheFeedForThisComputer(t *testing.T) {
	dir := testenv.HermeticHome(t)
	savedG := g
	t.Cleanup(func() { g = savedG })
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ip/2a04:2a01:9::abcd/lookups" {
			t.Errorf("path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"object":"identity-lookups","address":"2a04:2a01:9::abcd","count":1,"lookups":[{"ts":1000,"qtype":"TLSA","source":"auth-zone","client_src":"2001:db8:1::/48"}]}`))
	}))
	defer feed.Close()
	agentFile := filepath.Join(dir, "agent")
	if err := os.WriteFile(agentFile, []byte("2a04:2a01:9::abcd"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := NewRootCommand()
	root.SilenceUsage, root.SilenceErrors = true, true
	var out strings.Builder
	root.SetOut(&out)
	root.SetArgs([]string{"identity", "lookups", "--rdap-url", feed.URL, "--agent-file", agentFile,
		"--key-file", filepath.Join(dir, "no-key")})
	var err error
	captureStd(t, func() { err = root.Execute() })
	if err != nil {
		t.Fatalf("identity lookups: %v", err)
	}
	s := out.String()
	if !strings.Contains(s, "a resolver at 2001:db8:1::/48 looked up this identity's key record (TLSA)") || !strings.Contains(s, "Not recorded:") {
		t.Fatalf("output = %q", s)
	}
}
