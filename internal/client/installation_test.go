// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/instcfg"
)

func useCorp(t *testing.T) {
	t.Helper()
	doc := filepath.Join(t.TempDir(), "installation.yaml")
	const yaml = "installation:\n  name: corp\n  base_domain: corp.example\nnetwork:\n  asn: 65000\n  agent_prefix: 2001:db8:a000::/36\n" +
		"dns:\n  nameservers: [ns1.corp.example, ns2.corp.example]\n"
	if err := os.WriteFile(doc, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(instcfg.EnvVar, doc)
	instcfg.Reset()
	t.Cleanup(instcfg.Reset)
	if inst := instcfg.Current(); inst.IsPublic() || inst.Warning != "" {
		t.Fatalf("the document is not in effect: %+v", inst)
	}
}

// The control calls go to the installation's own server, and the address check to the server whose tunnel it is.
func TestAnInstallationsClientStaysInIt(t *testing.T) {
	useCorp(t)
	for _, c := range []struct{ control, echo, wantControl, wantEcho string }{
		{"", "", "https://ns1.corp.example/api/query", "https://ns1.corp.example/egress-ip"},
		{"https://ns2.corp.example/api/query", "", "https://ns2.corp.example/api/query", "https://ns2.corp.example/egress-ip"},
		{"", "https://echo.corp.example/ip", "https://ns1.corp.example/api/query", "https://echo.corp.example/ip"},
	} {
		cl := New(Config{ControlURL: c.control, EchoURL: c.echo})
		if cl.controlURL != c.wantControl || cl.echoURL != c.wantEcho {
			t.Errorf("control %q, echo %q: got %q and %q", c.control, c.echo, cl.controlURL, cl.echoURL)
		}
	}
}

// sentTo records the hosts a request reached, and answers with a redirect to `to` when it is set.
type sentTo struct {
	hosts []string
	to    string
}

func (s *sentTo) RoundTrip(req *http.Request) (*http.Response, error) {
	s.hosts = append(s.hosts, req.URL.Hostname())
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: req}
	if s.to != "" {
		resp.StatusCode = http.StatusTemporaryRedirect
		resp.Header.Set("Location", s.to)
	}
	return resp, nil
}

// askWithKey sends one keyed request to host through the guard, and returns the hosts it reached.
func askWithKey(t *testing.T, host string) ([]string, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	New(Config{Cred: Credential{Value: "k", Source: SourceFlag}}).applyAuth(req)
	net := &sentTo{}
	resp, err := keepKeyHome(&http.Client{Transport: net}).Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	return net.hosts, err
}

// Every host this client dials on its own is one of the installation, and a key reaches no other.
func TestNoKeyLeavesTheInstallation(t *testing.T) {
	useCorp(t)
	inst := instcfg.Current()
	c := New(Config{Cred: Credential{Value: "k", Source: SourceFlag}})
	for _, u := range append([]string{c.controlURL, c.rdapURL, c.verifyURL, c.echoURL, DefaultEcho(""), DefaultRDAPBase()}, c.monitorURLs...) {
		p, err := url.Parse(u)
		if err != nil || p.Scheme != "https" || !inst.Owns(p.Hostname()) {
			t.Errorf("%q is not in the installation (%v)", u, err)
		}
	}

	hosts := []string{"graph.whisper.online", "rdap.whisper.online", "ns1.whisper.online", "ns2.whisper.online", "whisper.online",
		"console.whisper.security", "mcp.whisper.security", "corp.example.whisper.online", "notcorp.example", "[2a04:2a01::1]"} // agent block: another installation must refuse it
	for _, h := range hosts {
		if hosts, err := askWithKey(t, h); !errors.Is(err, instcfg.ErrOutside) || len(hosts) != 0 {
			t.Errorf("a key went to %s: %v", h, err)
		}
	}
	for _, h := range []string{"ns1.corp.example", "doh.corp.example", "corp.example", "[2001:db8:a000::5]", "127.0.0.1:8080"} {
		if hosts, err := askWithKey(t, h); err != nil || len(hosts) != 1 {
			t.Errorf("%s is the installation's own: %v", h, err)
		}
	}
	net := &sentTo{}
	resp, err := keepKeyHome(&http.Client{Transport: net}).Get("https://example.org/")
	if err != nil || len(net.hosts) != 1 {
		t.Fatalf("a request without a key passes: %v", err)
	}
	_ = resp.Body.Close()
}

// Both clients of New sit on the guard, and the browser sign-in asks it.
func TestEveryKeyedPathIsGuarded(t *testing.T) {
	useCorp(t)
	net := &sentTo{}
	hc := &http.Client{Transport: net}
	c := New(Config{Cred: Credential{Value: "k", Source: SourceFlag}, ControlURL: DefaultControlURL, MonitorURL: "https://ns1.whisper.online/monitor/stream", HTTPClient: hc})
	if _, err := c.Query(t.Context(), "RETURN 1"); !errors.Is(err, instcfg.ErrOutside) {
		t.Errorf("query: %v", err)
	}
	if _, err := c.Text2Cypher(t.Context(), "", Text2CypherRequest{Question: "q"}); !errors.Is(err, instcfg.ErrOutside) {
		t.Errorf("text2cypher: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, c.MonitorURL(), nil)
	c.applyAuth(req)
	if _, err := c.sse.Do(req); !errors.Is(err, instcfg.ErrOutside) {
		t.Errorf("stream: %v", err)
	}
	if _, err := DeviceAuthorize(t.Context(), hc, ""); err == nil {
		t.Error("a browser sign-in went to the public console")
	}
	if _, err := PollDeviceToken(t.Context(), hc, "", "code", 0, 0); err == nil {
		t.Error("a device code went to the public console")
	}
	if len(net.hosts) != 0 {
		t.Errorf("sent to %v", net.hosts)
	}
}

// A redirect is a request of its own: one that points outside is refused at that hop.
func TestARedirectTakesNoKeyOutside(t *testing.T) {
	useCorp(t)
	net := &sentTo{to: "https://graph.whisper.online/api/query"}
	c := New(Config{Cred: Credential{Value: "k", Source: SourceFlag}, HTTPClient: &http.Client{Transport: net}})
	req, _ := http.NewRequest(http.MethodGet, "https://ns1.corp.example/", nil)
	c.applyAuth(req)
	_, _ = c.http.Do(req)
	if len(net.hosts) != 1 || net.hosts[0] != "ns1.corp.example" {
		t.Errorf("sent to %v", net.hosts)
	}
}

// A document that is set but cannot be read is no reason to send its key to the public installation.
func TestARefusedDocumentSendsNoKeyAnywhere(t *testing.T) {
	t.Setenv(instcfg.EnvVar, filepath.Join(t.TempDir(), "missing.yaml"))
	instcfg.Reset()
	t.Cleanup(instcfg.Reset)
	net := &sentTo{}
	c := New(Config{Cred: Credential{Value: "k", Source: SourceFlag}, HTTPClient: &http.Client{Transport: net}})
	if _, err := c.Query(t.Context(), "RETURN 1"); !errors.Is(err, instcfg.ErrOutside) || len(net.hosts) != 0 {
		t.Errorf("%v, sent to %v", err, net.hosts)
	}
}
