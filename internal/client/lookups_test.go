// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestIdentityLookups_ReadsTheFeedKeyless(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ip/2a04:2a01:9::abcd/lookups" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if r.URL.Query().Get("since") != "-7d" {
			t.Errorf("since = %q", r.URL.Query().Get("since"))
		}
		if r.Header.Get("X-API-Key") != "" || r.Header.Get("Authorization") != "" {
			t.Error("the lookups feed is keyless; no auth header may be sent")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"identity-lookups","address":"2a04:2a01:9::abcd","count":1,"lookups":[{"ts":1000,"kind":"lookups","qname":"d.c.b.a.ip6.arpa","qtype":"PTR","rcode":"NOERROR","source":"auth-zone","client_src":"2001:db8:1::/48","extra":7}]}`))
	}))
	defer srv.Close()
	c := New(Config{RDAPURL: srv.URL, Cred: Credential{Value: "whisper_live_x"}})
	got, err := c.IdentityLookups(context.Background(), netip.MustParseAddr("2a04:2a01:9::abcd"), " -7d ")
	if err != nil {
		t.Fatal(err)
	}
	if got.Count != 1 || len(got.Lookups) != 1 {
		t.Fatalf("feed = %+v", got)
	}
	l := got.Lookups[0]
	if l.TS != 1000 || l.QType != "PTR" || l.Source != "auth-zone" || l.ClientSrc != "2001:db8:1::/48" {
		t.Fatalf("row = %+v", l)
	}
}

func TestIdentityLookups_EmptyAndRefused(t *testing.T) {
	status := 200
	body := `{"object":"identity-lookups","address":"2a04:2a01:9::1","count":0}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c := New(Config{RDAPURL: srv.URL})
	a := netip.MustParseAddr("2a04:2a01:9::1")

	got, err := c.IdentityLookups(context.Background(), a, "")
	if err != nil || got.Lookups == nil || len(got.Lookups) != 0 {
		t.Fatalf("empty feed = %+v, %v; want a non-nil empty list", got, err)
	}

	status, body = 400, "provide a valid IP literal"
	if _, err := c.IdentityLookups(context.Background(), a, ""); err == nil || !strings.Contains(err.Error(), "provide a valid IP literal") {
		t.Fatalf("400 = %v, want the server's words", err)
	}

	status, body = 200, "<html>captive portal</html>"
	if _, err := c.IdentityLookups(context.Background(), a, ""); err == nil || !strings.Contains(err.Error(), "non-JSON") {
		t.Fatalf("HTML body = %v, want a non-JSON error", err)
	}
}

// The network of a row is a detail: whatever shape it arrives in, the rest of the feed still reads.
func TestIdentityLookups_ReadsTheNetworkLiberally(t *testing.T) {
	for raw, want := range map[string]ASNumber{
		`64500`: 64500, `"64500"`: 64500, `"AS64500"`: 64500, `"as4200000000"`: 4200000000,
		`null`: 0, `""`: 0, `"unknown"`: 0, `-1`: 0, `4294967296`: 0, `{"n":1}`: 0,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"lookups":[{"ts":7,"client_src":"2001:db8:1::/48","src_asn":` + raw + `,"src_cc":"NL"},{"ts":8}]}`))
		}))
		got, err := New(Config{RDAPURL: srv.URL}).IdentityLookups(context.Background(), netip.MustParseAddr("2a04:2a01:9::1"), "")
		srv.Close()
		if err != nil {
			t.Errorf("src_asn %s: %v", raw, err)
			continue
		}
		if len(got.Lookups) != 2 || got.Lookups[0].SrcASN != want || got.Lookups[0].SrcCC != "NL" ||
			got.Lookups[1].SrcASN != 0 || got.Lookups[1].SrcCC != "" {
			t.Errorf("src_asn %s: rows = %+v, want %d", raw, got.Lookups, want)
		}
	}
}
