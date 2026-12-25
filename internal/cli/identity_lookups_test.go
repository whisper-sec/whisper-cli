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
	if !strings.Contains(string(b), `"groups":[]`) || !strings.Contains(string(b), `"networks":[]`) {
		t.Fatalf("json = %s, want groups and networks as empty arrays", b)
	}
}

func TestGroupLookups_RollsSourcesUpByASNAndCountry(t *testing.T) {
	rows := []client.IdentityLookup{
		{TS: 6000, QType: "PTR", Source: "auth-zone", ClientSrc: "2001:db8:1::/48"}, // not annotated yet
		{TS: 5000, QType: "PTR", Source: "auth-zone", ClientSrc: "2001:db8:1::/48", SrcASN: 64500, SrcCC: "nl"},
		{TS: 4000, QType: "PTR", Source: "auth-zone", ClientSrc: "198.51.100.0/24", SrcASN: 64500, SrcCC: "NL"},
		{TS: 3000, QType: "PTR", Source: "auth-zone", ClientSrc: "203.0.113.0/24", SrcASN: 64500, SrcCC: "DE"},
		{TS: 2000, QType: "PTR", Source: "auth-zone", ClientSrc: "192.0.2.0/24"},
		{TS: 1000, QType: "RDAP", Source: "verify", ClientSrc: "", SrcASN: 64501, SrcCC: "FR"},
	}
	v := groupLookups(netip.MustParseAddr("2a04:2a01:9::1"), "", rows)
	b, err := json.Marshal(v.Networks)
	if err != nil {
		t.Fatal(err)
	}
	// One AS number in two countries is two networks. A source whose network is not known, and a
	// check with no recorded source, are counted under neither key: absent, never empty.
	want := `[{"src_asn":64500,"src_cc":"NL","sources":["2001:db8:1::/48","198.51.100.0/24"],"lookups":3},` +
		`{"src_asn":64500,"src_cc":"DE","sources":["203.0.113.0/24"],"lookups":1},` +
		`{"sources":["192.0.2.0/24","an unrecorded source"],"lookups":2}]`
	if string(b) != want {
		t.Fatalf("networks =\n%s\nwant\n%s", b, want)
	}
	g, err := json.Marshal(v.Groups)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(g), `{"source":"2001:db8:1::/48","src_asn":64500,"src_cc":"NL","lookups":[`) ||
		!strings.Contains(string(g), `{"source":"192.0.2.0/24","lookups":[`) {
		t.Fatalf("groups = %s", g)
	}
}

func TestIdentityLookups_JSONCarriesAndGroupsByNetwork(t *testing.T) {
	dir := testenv.HermeticHome(t)
	savedG := g
	t.Cleanup(func() { g = savedG })
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"object":"identity-lookups","address":"2a04:2a01:9::abcd","count":2,"lookups":[` +
			`{"ts":2000,"qtype":"TLSA","source":"auth-zone","client_src":"2001:db8:1::/48","src_asn":64500,"src_cc":"NL"},` +
			`{"ts":1000,"qtype":"PTR","source":"auth-zone","client_src":"192.0.2.0/24"}]}`))
	}))
	defer feed.Close()
	agentFile := filepath.Join(dir, "agent")
	if err := os.WriteFile(agentFile, []byte("2a04:2a01:9::abcd"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := NewRootCommand()
	root.SilenceUsage, root.SilenceErrors = true, true
	root.SetArgs([]string{"identity", "lookups", "--json", "--rdap-url", feed.URL, "--agent-file", agentFile,
		"--key-file", filepath.Join(dir, "no-key")})
	var err error
	stdout, _ := captureStd(t, func() { err = root.Execute() })
	if err != nil {
		t.Fatalf("identity lookups --json: %v", err)
	}
	var got struct {
		Groups, Networks []map[string]any
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("%v in %q", err, stdout)
	}
	if len(got.Groups) != 2 || len(got.Networks) != 2 {
		t.Fatalf("output = %s", stdout)
	}
	for _, rows := range [][]map[string]any{got.Groups, got.Networks} {
		if rows[0]["src_asn"] != float64(64500) || rows[0]["src_cc"] != "NL" {
			t.Errorf("the known network = %v", rows[0])
		}
		if _, ok := rows[1]["src_asn"]; ok {
			t.Errorf("an unknown AS number must be absent: %v", rows[1])
		}
		if _, ok := rows[1]["src_cc"]; ok {
			t.Errorf("an unknown country must be absent: %v", rows[1])
		}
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
