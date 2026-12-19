// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package trustverify

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The error and fallback paths of the public record's readers, each driven on its own.

// urlFetcher answers by URL suffix; anything unlisted is a 404. It has no headers.
type urlFetcher map[string]struct {
	body   string
	status int
	err    error
}

func (f urlFetcher) Get(_ context.Context, u string) ([]byte, int, error) {
	for suffix, r := range f {
		if strings.HasSuffix(u, suffix) {
			return []byte(r.body), r.status, r.err
		}
	}
	return nil, 404, nil
}

func (f urlFetcher) GetPinned(context.Context, string, string, string, TLSAPin) ([]byte, int, error) {
	return nil, 0, errors.New("not pinned")
}

func txNote(t *testing.T, fx txFixture) string {
	t.Helper()
	var obj transparencyObject
	if err := json.Unmarshal([]byte(fx.obj), &obj); err != nil || obj.Ledger == nil {
		t.Fatalf("fixture: %v", err)
	}
	return obj.Ledger.Checkpoint
}

func TestResolverNameNamesTheTransport(t *testing.T) {
	if got := resolverName(Options{ResolverAddr: " 192.0.2.53 "}); got != "192.0.2.53" {
		t.Fatal(got)
	}
	if got := resolverName(Options{Resolver: NewNetResolver("192.0.2.53")}); got != "192.0.2.53:53" {
		t.Fatal(got)
	}
	if got := resolverName(Options{Resolver: newMapResolver()}); got != "system" {
		t.Fatal(got)
	}
}

func TestPublishedRecordsRefuseTooManyOfAKind(t *testing.T) {
	fx, _, _ := recordFixture(t)
	var many []dns.RR
	for i := 0; i <= maxServedPerKind; i++ {
		many = append(many, &dns.SSHFP{Hdr: hdr(agentFQDN, dns.TypeSSHFP), Algorithm: 3, Type: 2,
			FingerPrint: fmt.Sprintf("%064x", i+1)})
	}
	fx.h.res.set(agentFQDN, dns.TypeSSHFP, signed(t, fx, many...))
	rec := read(t, fx, testAddr)
	if s := recordOf(rec, "ssh"); s.State != RecordFailed || !strings.Contains(s.Detail, "more than") || len(s.Values) != 0 {
		t.Fatalf("%+v", s)
	}
}

func TestRDAPReaderPaths(t *testing.T) {
	ctx := context.Background()
	if r := readRDAP(ctx, urlFetcher{}, "https://r", "", "", false); r.State != RecordUnchecked || !strings.Contains(r.Detail, "no address") {
		t.Fatalf("%+v", r)
	}
	ok := fmt.Sprintf(`{"objectClassName":"ip network","handle":"h","startAddress":%q,"endAddress":%q,"status":["active"]}`, testAddr, testAddr)
	// A status that is neither 200 nor 404 is unchecked, not a verdict.
	f := urlFetcher{"/ip/" + testAddr: {status: 503}}
	if r := readRDAP(ctx, f, "https://r", testAddr, "", false); r.State != RecordUnchecked || !strings.Contains(r.Detail, "503") {
		t.Fatalf("%+v", r)
	}
	// An unproven name is not compared, and says so.
	f = urlFetcher{"/ip/" + testAddr: {body: ok, status: 200}}
	if r := readRDAP(ctx, f, "https://r", testAddr, "x.example", false); r.State != RecordValidated || !strings.Contains(r.Detail, "not compared") {
		t.Fatalf("%+v", r)
	}
	// The domain object cannot be fetched: unchecked when nothing else is wrong...
	f = urlFetcher{"/ip/" + testAddr: {body: ok, status: 200}, "/domain/x.example": {err: errors.New("reset")}}
	if r := readRDAP(ctx, f, "https://r", testAddr, "x.example", true); r.State != RecordUnchecked || !strings.Contains(r.Detail, "domain object could not be fetched") {
		t.Fatalf("%+v", r)
	}
	// ...and failed when the ip object already disagrees.
	bad := fmt.Sprintf(`{"objectClassName":"autnum","handle":"h","startAddress":%q,"endAddress":%q,"status":["active"]}`, testAddr, testAddr)
	f = urlFetcher{"/ip/" + testAddr: {body: bad, status: 200}, "/domain/x.example": {err: errors.New("reset")}}
	if r := readRDAP(ctx, f, "https://r", testAddr, "x.example", true); r.State != RecordFailed || !strings.Contains(r.Detail, "not an ip network") {
		t.Fatalf("%+v", r)
	}
	// A domain answer that is not RDAP JSON is a failure.
	f = urlFetcher{"/ip/" + testAddr: {body: ok, status: 200}, "/domain/x.example": {body: "<html>", status: 200}}
	if r := readRDAP(ctx, f, "https://r", testAddr, "x.example", true); r.State != RecordFailed || !strings.Contains(r.Detail, "RDAP JSON") {
		t.Fatalf("%+v", r)
	}
}

func TestTransparencyReaderPaths(t *testing.T) {
	ctx := context.Background()
	fx := buildTxFixture(t)
	opts := func(f Fetcher) Options {
		return Options{Fetcher: f, JWKSURLs: []string{"https://r/.well-known/jwks.json"}}
	}
	if r := readTransparencyRecord(ctx, opts(urlFetcher{}), "https://r", "", nil, "", ledgerAnchor{}); r.State != RecordUnchecked || !strings.Contains(r.Detail, "no address") {
		t.Fatalf("%+v", r)
	}
	f := urlFetcher{"/transparency": {err: errors.New("timeout")}}
	if r := readTransparencyRecord(ctx, opts(f), "https://r", fx.address, nil, "", ledgerAnchor{}); r.State != RecordUnchecked || !strings.Contains(r.Detail, "could not be fetched") {
		t.Fatalf("%+v", r)
	}
	f = urlFetcher{"/transparency": {status: 500}}
	if r := readTransparencyRecord(ctx, opts(f), "https://r", fx.address, nil, "", ledgerAnchor{}); r.State != RecordUnchecked || !strings.Contains(r.Detail, "HTTP 500") {
		t.Fatalf("%+v", r)
	}
	// Without the DNSSEC anchor the feed still verifies, under the served keys: trust-on-pin, and
	// so unanchored, never validated, with the checkpoint's reason in the detail.
	f = urlFetcher{"/transparency": {body: fx.obj, status: 200}, "jwks.json": {body: fx.jwks, status: 200},
		"/checkpoint/key": {body: fx.ledgerKey, status: 200}}
	why := ledgerAnchor{RecordUnchecked, "the ledger key's DNSSEC anchor at x could not be read: timeout"}
	r := readTransparencyRecord(ctx, opts(f), "https://r", fx.address, nil, "ledger key: absent", why)
	if r.State != RecordUnanchored || r.TrustLevel != string(TrustOnPin) || !strings.Contains(r.Detail, "DNSSEC key anchor was not available") ||
		r.Inclusion != RecordUnanchored || !strings.Contains(r.Detail, why.detail) || len(r.Events) != 1 {
		t.Fatalf("%+v", r)
	}
	// A ledger that verifies under the served key and holds no leaf for the address proves no
	// absence either: unanchored. (Under an anchored key it is an absence; see the record tests.)
	i := strings.Index(fx.obj, `"leaves":[`)
	j := strings.Index(fx.obj[i:], "]}]") + i + 3
	f["/transparency"] = struct {
		body   string
		status int
		err    error
	}{body: fx.obj[:i] + `"leaves":[]` + fx.obj[j:], status: 200}
	if r := readTransparencyRecord(ctx, opts(f), "https://r", fx.address, nil, "", ledgerAnchor{}); r.Inclusion != RecordUnanchored || r.IncludedLeaves != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestCheckpointReaderPaths(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	fx := buildTxFixture(t)
	note := txNote(t, fx)
	type resp = struct {
		body   string
		status int
		err    error
	}
	// A plain Fetcher has no headers: the signature is still checked, and no claim is invented.
	f := urlFetcher{"/checkpoint": resp{body: note, status: 200}, "/checkpoint/key": resp{body: fx.ledgerKey, status: 200}}
	// The key is the one the same server publishes, so the verified signature is unanchored:
	// never validated.
	got := readCheckpoint(ctx, f, "https://r", nil, ledgerAnchor{}, now)
	if got.State != RecordUnanchored || got.Claim != "" || !strings.HasPrefix(got.KeyAnchor, "published ") || got.KeyID != fx.keyIDHex ||
		!strings.Contains(got.Detail, "not anchored") {
		t.Fatalf("%+v", got)
	}
	// Why it is not anchored is said in the detail.
	why := ledgerAnchor{RecordUnchecked, "the ledger key's DNSSEC anchor at x could not be read: timeout"}
	if got := readCheckpoint(ctx, f, "https://r", nil, why, now); got.State != RecordUnanchored || !strings.Contains(got.Detail, why.detail) {
		t.Fatalf("%+v", got)
	}
	// An anchor that did not validate is a failure, and the published key is not asked in its place.
	bogus := ledgerAnchor{RecordFailed, "the ledger key's DNSSEC anchor at x did not validate: bad RRSIG"}
	if got := readCheckpoint(ctx, f, "https://r", nil, bogus, now); got.State != RecordFailed || got.KeyID != "" ||
		!strings.Contains(got.Detail, "bad RRSIG") || !strings.Contains(got.Detail, "not held to the key") {
		t.Fatalf("%+v", got)
	}
	cases := []struct {
		name  string
		f     urlFetcher
		state string
		says  string
	}{
		{"unreachable", urlFetcher{"/checkpoint": resp{err: errors.New("refused")}}, RecordUnchecked, "could not be fetched"},
		{"not served", urlFetcher{"/checkpoint": resp{status: 503}}, RecordUnchecked, "HTTP 503"},
		{"no key", urlFetcher{"/checkpoint": resp{body: note, status: 200}}, RecordUnchecked, "ledger key could not be read"},
		{"key not json", urlFetcher{"/checkpoint": resp{body: note, status: 200}, "/checkpoint/key": resp{body: "{", status: 200}},
			RecordUnchecked, "ledger key could not be read"},
	}
	for _, c := range cases {
		if got := readCheckpoint(ctx, c.f, "https://r", nil, ledgerAnchor{}, now); got.State != c.state || !strings.Contains(got.Detail, c.says) {
			t.Fatalf("%s: %+v", c.name, got)
		}
	}
	// A key with the right id and the wrong bytes: the signature does not verify.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	var k map[string]any
	_ = json.Unmarshal([]byte(fx.ledgerKey), &k)
	k["public_key"] = base64.StdEncoding.EncodeToString(other)
	kb, _ := json.Marshal(k)
	f = urlFetcher{"/checkpoint": resp{body: note, status: 200}, "/checkpoint/key": resp{body: string(kb), status: 200}}
	if got := readCheckpoint(ctx, f, "https://r", nil, ledgerAnchor{}, now); got.State != RecordFailed || !strings.Contains(got.Detail, "does not verify") {
		t.Fatalf("%+v", got)
	}
}

func TestGetHeadersReturnsTheClaimHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gone" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set(CheckpointClaimHeader, "a claim")
		_, _ = w.Write([]byte("note"))
	}))
	defer srv.Close()
	hf := NewHTTPFetcher().(HeaderFetcher)
	body, status, h, err := hf.GetHeaders(context.Background(), srv.URL+"/checkpoint")
	if err != nil || status != 200 || string(body) != "note" || h.Get(CheckpointClaimHeader) != "a claim" {
		t.Fatalf("%q %d %v %v", body, status, h, err)
	}
	if _, status, _, err := hf.GetHeaders(context.Background(), srv.URL+"/gone"); err != nil || status != 404 {
		t.Fatalf("%d %v", status, err)
	}
	if _, _, _, err := hf.GetHeaders(context.Background(), "http://127.0.0.1:1/x"); err == nil {
		t.Fatal("a refused connection is an error")
	}
	if _, _, _, err := hf.GetHeaders(context.Background(), "://bad"); err == nil {
		t.Fatal("a bad URL is an error")
	}
}
