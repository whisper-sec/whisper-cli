// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package instcfg

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// The smallest document an installation can state: everything else derives.
const smallDoc = `installation: { name: lab, base_domain: example.net }
network:      { asn: 64496, agent_prefix: 2001:db8:a000::/35 }
`

func TestPublicIsTheLongStandingValues(t *testing.T) {
	p := Public()
	if !p.IsPublic() || p.Backend() != "ns1.whisper.online" {
		t.Fatalf("public = %+v", p)
	}
	want := []string{"https://ns1.whisper.online", "https://ns2.whisper.online"}
	if !reflect.DeepEqual(p.Backends(), want) {
		t.Fatalf("backends = %v, want %v", p.Backends(), want)
	}
	if p.RDAPURL() != "https://rdap.whisper.online" {
		t.Fatalf("rdap = %s", p.RDAPURL())
	}
	if got := strings.Join(p.MonitorURLs(), " "); got != "https://ns1.whisper.online/monitor/stream https://ns2.whisper.online/monitor/stream" {
		t.Fatalf("monitor = %s", got)
	}
	if p.AgentPrefix.String() != "2a04:2a01::/32" {
		t.Fatalf("agent prefix = %v", p.AgentPrefix)
	}
	if got := p.ServicePrefix().String(); got != "2a04:2a01:0:53::/64" {
		t.Fatalf("service prefix = %s", got)
	}
	if got := prefixes(p.ReservedPrefixes()); got != "2a04:2a00::/32 2a04:2a01::/48" {
		t.Fatalf("reserved = %s", got)
	}
	r := p.AgentPlaneResolvers()
	if r[0].String() != "2a04:2a01:0:53::1" || r[1].String() != "2a04:2a01:0:53:8000::1" {
		t.Fatalf("agent-plane resolvers = %v", r)
	}
	if o, ok := p.OfficeResolver(); !ok || o.String() != "2a04:2a00::53" {
		t.Fatalf("office resolver = %v %v", o, ok)
	}
}

// publicDoc is the public installation document as the server ships it, comments dropped.
// A private test holds this copy to the server's own file; here it must parse to exactly
// Public(), and count as public.
const publicDoc = `version: 1

installation:
  name: public
  base_domain: whisper.online

network:
  asn: 219419
  agent_prefix: 2a04:2a01::/32
  infra_prefix: 2a04:2a00::/32
  upstreams:
    - "[2a04:2a00::53]:53"
    - "[2606:4700:4700::1111]:53"
    - "1.1.1.1:53"
  holder_country: NL
  allocations:
    - prefix: 2a04:2a01::/32
      rir_name: WHISPER-AGENTS
      purpose: per-agent identity addresses, one /128 per agent
    - prefix: 2a04:2a00::/32
      rir_name: WHISPER-INFRA
      purpose: Whisper infrastructure, including the resolver and the public service addresses

dns:
  nameservers:
    - { name: ns1.whisper.online, v4: [78.141.218.153], v6: ["2a05:f480:1400:ab7::fe45:10c"] }
    - { name: ns2.whisper.online, v4: [45.32.186.184], v6: ["2001:19f0:5000:15f6::fe45:110"] }
  asn_zone: as219419.net

identity:
  ledger_origin: whisper.online/ledger/g2
  oauth_issuer: https://clerk.whisper.security

operator:
  contact_domain: whisper.security
`

func TestPublicDocumentParsesToPublic(t *testing.T) {
	got, err := Parse([]byte(publicDoc))
	if err != nil {
		t.Fatal(err)
	}
	got.Source = "built-in"
	if !reflect.DeepEqual(got, Public()) {
		t.Fatalf("parsed public document = %+v\nwant %+v", got, Public())
	}
	if !got.IsPublic() {
		t.Fatal("the public document is not public")
	}
}

func TestSmallDocumentDerives(t *testing.T) {
	inst, err := Parse([]byte(smallDoc))
	if err != nil {
		t.Fatal(err)
	}
	if inst.IsPublic() || inst.Name != "lab" || inst.Backend() != "ns1.example.net" {
		t.Fatalf("inst = %+v", inst)
	}
	if got := strings.Join(inst.Backends(), " "); got != "https://ns1.example.net https://ns2.example.net" {
		t.Fatalf("backends = %s", got)
	}
	if inst.RDAPURL() != "https://rdap.example.net" {
		t.Fatalf("rdap = %s", inst.RDAPURL())
	}
	if got := inst.ServicePrefix().String(); got != "2001:db8:a000:53::/64" {
		t.Fatalf("service prefix = %s", got)
	}
	if got := prefixes(inst.ReservedPrefixes()); got != "2001:db8:a000::/48" {
		t.Fatalf("reserved = %s", got)
	}
	if _, ok := inst.OfficeResolver(); ok {
		t.Fatal("no infra block stated, so there is no office resolver")
	}
	r := inst.AgentPlaneResolvers()
	if r[0].String() != "2001:db8:a000:53::1" || r[1].String() != "2001:db8:a000:53:8000::1" {
		t.Fatalf("resolvers = %v", r)
	}
}

func TestLiberalForms(t *testing.T) {
	doc := `Installation:
  base-domain: Example.NET.
network:
  agent-prefix: 2001:db8:a000::1/35
  infra_prefix: 2001:db8:f000::/36
dns:
  nameservers:
    - a.example.net.
    - { name: B.example.net, v6: ["2001:db8:f000::2"] }
hosts: { rdap: whois.example.net. }
x-extension: ignored
operator: { contact_domain: example.org }
`
	inst, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if inst.Name != "example.net" || inst.BaseDomain != "example.net" {
		t.Fatalf("name/base = %q %q", inst.Name, inst.BaseDomain)
	}
	if inst.AgentPrefix.String() != "2001:db8:a000::/35" {
		t.Fatalf("host bits not masked: %v", inst.AgentPrefix)
	}
	if got := strings.Join(inst.Nameservers, " "); got != "a.example.net b.example.net" {
		t.Fatalf("nameservers = %s", got)
	}
	if inst.RDAPHost != "whois.example.net" {
		t.Fatalf("rdap host = %s", inst.RDAPHost)
	}
	if o, ok := inst.OfficeResolver(); !ok || o.String() != "2001:db8:f000::53" {
		t.Fatalf("office = %v %v", o, ok)
	}
}

func TestJSONIsAccepted(t *testing.T) {
	inst, err := Parse([]byte(`{"installation":{"name":"lab","base_domain":"example.net"},"network":{"agent_prefix":"2001:db8::/32"}}`))
	if err != nil || inst.Backend() != "ns1.example.net" {
		t.Fatalf("inst = %+v, err = %v", inst, err)
	}
}

func TestRefusals(t *testing.T) {
	cases := map[string]string{
		"":                   "empty",
		"- a\n- b\n":         "not a map",
		"installation: {}\n": "base_domain is required",
		"installation: { base_domain: nodot }\nnetwork: { agent_prefix: 2001:db8::/32 }\n":                                             "not a domain",
		"installation: { base_domain: example.net }\n":                                                                                 "agent_prefix is required",
		"installation: { base_domain: example.net }\nnetwork: { agent_prefix: 10.0.0.0/8 }\n":                                          "not an IPv6 block",
		"installation: { base_domain: example.net }\nnetwork: { agent_prefix: 2001:db8::/96 }\n":                                       "a /16 to a /48",
		"installation: { base_domain: example.net }\nnetwork: { agent_prefix: banana }\n":                                              "not an address block",
		"installation: { base_domain: example.net }\nnetwork: { agent_prefix: 2001:db8::/32, infra_prefix: 2001:db8:1::/48 }\n":        "overlaps",
		"installation: { base_domain: example.net }\nnetwork: { agent_prefix: 2001:db8::/32 }\ndns: { nameservers: [\"bad name\"] }\n": "not a host name",
		"installation: [unclosed\n": "not a YAML or JSON document",
	}
	for doc, want := range cases {
		_, err := Parse([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Parse(%q) error = %v, want one containing %q", doc, err, want)
		}
	}
}

func TestResolvePrecedence(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	envDoc := write("env.yaml", strings.Replace(smallDoc, "example.net", "env.example", 1))
	userDoc := write("user.yaml", strings.Replace(smallDoc, "example.net", "user.example", 1))
	mdmDoc := write("mdm.yaml", strings.Replace(smallDoc, "example.net", "mdm.example", 1))
	missing := filepath.Join(dir, "absent.yaml")

	cases := []struct {
		env, user, managed string
		backend, source    string
	}{
		{"", missing, "", "ns1.whisper.online", "built-in"},
		{"", missing, mdmDoc, "ns1.mdm.example", "managed " + mdmDoc},
		{"", userDoc, mdmDoc, "ns1.user.example", "enrolment " + userDoc},
		{envDoc, userDoc, mdmDoc, "ns1.env.example", "env " + envDoc},
		{"PUBLIC", userDoc, mdmDoc, "ns1.whisper.online", "env WHISPER_INSTALLATION=public"},
	}
	for _, c := range cases {
		got := resolve(c.env, c.user, c.managed)
		if got.Backend() != c.backend || got.Source != c.source || got.Warning != "" {
			t.Errorf("resolve(%q,%q,%q) = %s from %q (warning %q), want %s from %q",
				c.env, c.user, c.managed, got.Backend(), got.Source, got.Warning, c.backend, c.source)
		}
	}
}

// A document that cannot be used never takes the client down: the public installation
// is in effect and the warning names the document and the reason.
func TestRefusedDocumentFailsOpenWithAReason(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("installation: { name: lab }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, got := range []Installation{
		resolve(bad, "", ""),
		resolve("", "", filepath.Join(dir, "absent.yaml")),
	} {
		if !got.IsPublic() || got.Warning == "" || !strings.Contains(got.Warning, dir) {
			t.Errorf("got %+v, want the public installation with a warning naming the document", got)
		}
	}
}

func TestSaveAndCurrent(t *testing.T) {
	testenv.HermeticHome(t)
	t.Setenv(EnvVar, "")
	SetManagedPath("")
	t.Cleanup(func() { SetManagedPath("") })

	if Current().Backend() != "ns1.whisper.online" {
		t.Fatalf("fresh home: %+v", Current())
	}
	if _, err := Save([]byte("not: [a document")); err == nil {
		t.Fatal("Save took a document that does not parse")
	}
	if _, err := os.Stat(UserFile()); !os.IsNotExist(err) {
		t.Fatalf("a refused document was written: %v", err)
	}
	inst, err := Save([]byte(smallDoc))
	if err != nil {
		t.Fatal(err)
	}
	if inst.Backend() != "ns1.example.net" || Current().Backend() != "ns1.example.net" {
		t.Fatalf("after save: %+v / %+v", inst, Current())
	}
	if AgentPrefix() != netip.MustParsePrefix("2001:db8:a000::/35") {
		t.Fatalf("agent prefix = %v", AgentPrefix())
	}
	fi, err := os.Stat(UserFile())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		t.Fatalf("mode %v is writable by others", fi.Mode().Perm())
	}
	if _, err := Save([]byte(" public\n")); err != nil {
		t.Fatal(err)
	}
	if !Current().IsPublic() {
		t.Fatalf("after reset to public: %+v", Current())
	}
	if _, err := os.Stat(UserFile()); !os.IsNotExist(err) {
		t.Fatalf("the enrolment file is still there: %v", err)
	}
}

func prefixes(ps []netip.Prefix) string {
	var s []string
	for _, p := range ps {
		s = append(s, p.String())
	}
	return strings.Join(s, " ")
}

// A document is public only when it says exactly what the public installation says. One that
// takes the name and changes anything else is another installation, and status shows it so.
func TestOnlyThePublicValuesArePublic(t *testing.T) {
	for name, doc := range map[string]string{
		"another backend":     strings.Replace(publicDoc, "ns1.whisper.online", "ns1.example.net", 1),
		"another agent block": strings.Replace(publicDoc, "agent_prefix: 2a04:2a01::/32", "agent_prefix: 2001:db8::/32", 1),
		"another base domain": strings.Replace(publicDoc, "base_domain: whisper.online", "base_domain: example.net", 1),
		"no infra block":      strings.Replace(publicDoc, "infra_prefix: 2a04:2a00::/32", "", 1),
		"another service /64": strings.Replace(publicDoc, "agent_prefix: 2a04:2a01::/32", "agent_prefix: 2a04:2a01::/32\n  service_prefix: 2a04:2a01:0:54::/64", 1),
	} {
		t.Run(name, func(t *testing.T) {
			inst, err := Parse([]byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			if inst.Name != PublicName || inst.IsPublic() {
				t.Fatalf("a document named public with other values counts as public: %+v", inst)
			}
		})
	}
	// Where it came from does not matter: the env's "public" and a copy of the file are public.
	if p := resolve("public", "", ""); !p.IsPublic() {
		t.Fatalf("env public: %+v", p)
	}
}

// The server's block rules (V6 and the agent plane's reservation), which the client must give
// the same answer to. AgentPlaneTest pins the same values on the server side.
func TestBlockMathsMatchesTheServer(t *testing.T) {
	doc := func(network string) string {
		return "installation: { name: lab, base_domain: example.net }\nnetwork: { " + network + " }\n"
	}
	cases := []struct {
		network, service, reserved string
	}{
		// the corp plane: a /35, the service /64 derived, its /48 reserved
		{"agent_prefix: 2a04:2a00:a000::/35", "2a04:2a00:a000:53::/64", "2a04:2a00:a000::/48"},
		// the widest and the narrowest planes V6 allows
		{"agent_prefix: 2001::/16", "2001:0:0:53::/64", "2001::/48"},
		{"agent_prefix: 2001:db8:a::/48", "2001:db8:a:53::/64", "2001:db8:a:53::/64"},
		// a stated service /64 is honoured, and the /48 that holds it is the one reserved
		{"agent_prefix: 2001:db8::/32, service_prefix: 2001:db8:7:1::/64", "2001:db8:7:1::/64", "2001:db8:7::/48"},
		{"agent_prefix: 2001:db8:a::/48, service_prefix: 2001:db8:a:ff::/64", "2001:db8:a:ff::/64", "2001:db8:a:ff::/64"},
	}
	for _, c := range cases {
		t.Run(c.network, func(t *testing.T) {
			inst, err := Parse([]byte(doc(c.network)))
			if err != nil {
				t.Fatal(err)
			}
			if got := inst.ServicePrefix().String(); got != c.service {
				t.Errorf("service prefix = %s, want %s", got, c.service)
			}
			if got := prefixes(inst.ReservedPrefixes()); got != c.reserved {
				t.Errorf("reserved = %s, want %s", got, c.reserved)
			}
			// the agent-plane resolvers sit inside the service /64
			for _, r := range inst.AgentPlaneResolvers() {
				if !inst.ServicePrefix().Contains(r) {
					t.Errorf("resolver %s is outside the service prefix %s", r, inst.ServicePrefix())
				}
			}
		})
	}
	for network, want := range map[string]string{
		"agent_prefix: 2001::/15":                                           "a /16 to a /48",
		"agent_prefix: 2001:db8:a:b::/56":                                   "a /16 to a /48",
		"agent_prefix: 2001:db8:a:b::/64":                                   "a /16 to a /48",
		"agent_prefix: 2001:db8::/32, service_prefix: 2001:db9:0:53::/64":   "outside network.agent_prefix",
		"agent_prefix: 2001:db8::/32, service_prefix: 2001:db8:0:5300::/56": "exactly a /64",
		"agent_prefix: 2001:db8::/32, service_prefix: 10.0.0.0/8":           "exactly a /64",
	} {
		if _, err := Parse([]byte(doc(network))); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want one containing %q", network, err, want)
		}
	}
}

// A document path that is not a regular file is refused at once: a device is never read
// without end, and the public installation stays in effect. The named-pipe case, which
// needs a FIFO, lives in fifo_unix_test.go.
func TestDocumentMustBeARegularFile(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(big, []byte(smallDoc+"#"+strings.Repeat("x", maxDocBytes)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	assertRefusedDocument(t, dir, "not a regular file")
	assertRefusedDocument(t, big, "larger than")
}

// assertRefusedDocument proves that resolving path falls back, promptly, to the public
// installation with a warning containing want, and that ReadDocument refuses it too.
func assertRefusedDocument(t *testing.T, path, want string) {
	t.Helper()
	done := make(chan Installation, 1)
	go func() { done <- resolve(path, "", "") }()
	select {
	case got := <-done:
		if !got.IsPublic() || !strings.Contains(got.Warning, want) {
			t.Errorf("%s: got %+v, want the public installation with a warning containing %q", path, got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: resolving the installation hung", path)
	}
	if _, err := ReadDocument(path); err == nil {
		t.Errorf("ReadDocument(%s) read it", path)
	}
}
