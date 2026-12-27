// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/relay"
)

func TestPairList_IsReadOverHTTPAndAFaultIsAnError(t *testing.T) {
	const list = `{"version":1,"pairs":[]}`
	status, body, served := http.StatusOK, list, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Token") != "a-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if status == http.StatusOK && r.Header.Get("If-None-Match") == `"1"` && body == list {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		served++
		w.Header().Set("ETag", `"1"`)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	header := filepath.Join(t.TempDir(), "header")
	if err := os.WriteFile(header, []byte("X-Token: a-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := pairListSource(srv.URL, header)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if b, err := src.ReadList(context.Background()); err != nil || string(b) != list {
			t.Fatalf("%q, %v", b, err)
		}
	}
	if served != 1 {
		t.Fatalf("an unchanged list was sent %d times", served)
	}
	status = http.StatusServiceUnavailable
	if b, err := src.ReadList(context.Background()); err == nil {
		t.Fatalf("a 503 was read as a list: %q", b)
	}
	status, body = http.StatusOK, `{"error":"no"}`
	for range 2 {
		if b, err := src.ReadList(context.Background()); err == nil {
			t.Fatalf("an answer that is no list was read as one: %q", b)
		}
	}
	none, err := pairListSource(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := none.ReadList(context.Background()); err == nil {
		t.Fatal("a refusal was read as a list")
	}
}

func TestPairListSource_ReadsTheFlag(t *testing.T) {
	if s, err := pairListSource("/var/lib/pairs.json", ""); err != nil || s != relay.ListSource(relay.FileList("/var/lib/pairs.json")) {
		t.Fatalf("%v, %v", s, err)
	}
	for _, bad := range [][2]string{{"/var/lib/pairs.json", "token"}, {"http://", ""}, {"http://192.0.2.1/", "/does/not/exist"}} {
		if _, err := pairListSource(bad[0], bad[1]); err == nil {
			t.Fatalf("%q was taken", bad)
		}
	}
}

func TestPairListSource_SendsNoHeaderInClearToAPublicHost(t *testing.T) {
	header := filepath.Join(t.TempDir(), "header")
	if err := os.WriteFile(header, []byte("X-Token: a-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, ok := range []string{"http://127.0.0.1:8080/l", "http://localhost/l", "http://[::1]:8080/l", "http://10.1.2.3/l",
		"http://192.168.1.2/l", "http://172.16.0.1/l", "http://100.64.0.1:8080/l", "http://[fd00::1]/l",
		"http://[::ffff:10.1.2.3]/l", "https://192.0.2.1/l", "https://relay.example/l"} {
		if _, err := pairListSource(ok, header); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://192.0.2.1/l", "http://relay.example/l", "HTTP://192.0.2.1/l", "http://[2001:db8::1]/l",
		"http://100.128.0.1/l", "http://[::ffff:192.0.2.1]/l", "http://localhost.example/l", "http://10.1.2.3@192.0.2.1/l"} {
		_, err := pairListSource(bad, header)
		if err == nil {
			t.Errorf("%s was given the header", bad)
		} else if strings.Contains(err.Error(), "a-token") {
			t.Errorf("%s: the refusal shows the header: %v", bad, err)
		}
	}
	if _, err := pairListSource("http://192.0.2.1/l", ""); err != nil {
		t.Errorf("a list read without a header: %v", err)
	}
}

// The environment is read once for a process, so a process of its own reads this one. Nothing is dialled.
func TestPairListSource_AsksANearHostWithoutTheProxyOfTheEnvironment(t *testing.T) {
	if os.Getenv("PAIR_LIST_PROXY_CHILD") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPairListSource_AsksANearHostWithoutTheProxyOfTheEnvironment$", "-test.v")
		for _, kv := range os.Environ() {
			if name, _, _ := strings.Cut(kv, "="); !strings.HasSuffix(strings.ToLower(name), "_proxy") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		cmd.Env = append(cmd.Env, "PAIR_LIST_PROXY_CHILD=1", "HTTP_PROXY=http://192.0.2.99:3128", "HTTPS_PROXY=http://192.0.2.99:3128")
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "5 hosts asked") {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	const proxy = "192.0.2.99:3128"
	for from, want := range map[string]string{
		"http://10.1.2.3:8080/l":   "10.1.2.3:8080",
		"http://100.64.0.1:8080/l": "100.64.0.1:8080",
		"http://[fd00::1]:8080/l":  "[fd00::1]:8080",
		"http://192.0.2.1/l":       proxy, // CONTROL: the proxy is set, and any other list still goes by it
		"https://10.1.2.3/l":       proxy,
	} {
		src, err := pairListSource(from, "")
		if err != nil {
			t.Fatal(err)
		}
		var dialled []string
		src.(*httpPairList).client.Transport.(*http.Transport).DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
			dialled = append(dialled, addr)
			return nil, errors.New("not dialled in a test")
		}
		if _, err := src.ReadList(context.Background()); err == nil {
			t.Fatalf("%s was read", from)
		}
		if !slices.Equal(dialled, []string{want}) {
			t.Errorf("%s dialled %q, want %s", from, dialled, want)
		}
	}
	t.Log("5 hosts asked")
}
