// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package instcfg

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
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

// The NAT64 prefix and the AS number are the installation's own: stated or not known, never the
// public installation's.
func TestNAT64AndASNAreTheInstallationsOwn(t *testing.T) {
	if p := Public(); p.NAT64.String() != "2a04:2a00:64::/96" || p.ASN != 219419 {
		t.Fatalf("public = %v AS%d", p.NAT64, p.ASN)
	}
	small, err := Parse([]byte(smallDoc))
	if err != nil {
		t.Fatal(err)
	}
	if small.NAT64.IsValid() || small.ASN != 64496 {
		t.Fatalf("none stated: nat64 %v, AS%d; want none and AS64496", small.NAT64, small.ASN)
	}
	with := func(network string) string {
		return "installation: { base_domain: example.net }\nnetwork: { agent_prefix: 2001:db8:a000::/35, " + network + " }\n"
	}
	got, err := Parse([]byte(with("asn: AS64497, nat64_prefix: \"2001:db8:64::/96\"")))
	if err != nil || got.NAT64.String() != "2001:db8:64::/96" || got.ASN != 64497 {
		t.Fatalf("stated: %+v %v", got, err)
	}
	for asn, want := range map[string]uint32{"64497": 64497, "as64497": 64497, "\"1.10\"": 65546, "example": 0, "-1": 0, "4294967296": 0} {
		if got, err := Parse([]byte(with("asn: " + asn))); err != nil || got.ASN != want {
			t.Errorf("asn %s reads as %d (%v), want %d", asn, got.ASN, err, want)
		}
	}
	for _, bad := range []string{"2001:db8:64::/64", "2001:db8:64:0:100::/96", "2001:db8:a000:64::/96", "::ffff:0:0/96", "none"} {
		if _, err := Parse([]byte(with("nat64_prefix: \"" + bad + "\""))); err == nil || !strings.Contains(err.Error(), "nat64_prefix") {
			t.Errorf("nat64_prefix %s: %v, want a refusal that names the key", bad, err)
		}
	}
}

// A public document saved before the key existed keeps the public NAT64.
func TestAnOlderPublicDocumentKeepsItsNAT64(t *testing.T) {
	var older []string
	for _, line := range strings.Split(publicDoc, "\n") {
		if !strings.Contains(line, "nat64_prefix") {
			older = append(older, line)
		}
	}
	got, err := Parse([]byte(strings.Join(older, "\n")))
	if err != nil || !got.IsPublic() || got.NAT64 != Public().NAT64 {
		t.Fatalf("%+v %v", got, err)
	}
	if got.ASN = 0; !got.Same(Public()) || !Public().Same(got) {
		t.Fatal("an older copy of the public document counts as another installation")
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
  nat64_prefix: 2a04:2a00:64::/96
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
	if inst.DoHHost != "doh.example.net" || !inst.Owns("whois.example.net") || inst.Owns("whisper.online") {
		t.Fatalf("doh host = %s", inst.DoHHost)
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

// The server's block rules (the length bounds and the agent plane's reservation), which the
// client must give the same answer to: the server's own tests pin the same values.
func TestBlockMathsMatchesTheServer(t *testing.T) {
	doc := func(network string) string {
		return "installation: { name: lab, base_domain: example.net }\nnetwork: { " + network + " }\n"
	}
	cases := []struct {
		network, service, reserved string
	}{
		// a /35: the service /64 derived, its /48 reserved
		{"agent_prefix: 2001:db8:a000::/35", "2001:db8:a000:53::/64", "2001:db8:a000::/48"},
		// the widest and the narrowest planes the bounds allow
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

// A key goes to the installation's own names and addresses, and to this machine. The public installation, whose services
// have several domains, refuses none.
func TestACredentialStaysInItsInstallation(t *testing.T) {
	inst, err := Parse([]byte(`installation: { name: lab, base_domain: example.net }
network: { agent_prefix: 2001:db8:a000::/35, infra_prefix: 2001:db8:f000::/36 }
dns: { nameservers: [ns1.example.org] }
hosts: { rdap: whois.example.com, doh: resolver.example.com }
`))
	if err != nil {
		t.Fatal(err)
	}
	for host, own := range map[string]bool{
		"example.net": true, "API.Example.NET.": true, "ns1.example.org": true, "whois.example.com": true,
		"resolver.example.com": true, "2001:db8:a000::1": true, "[2001:db8:f000::53]": true,
		"localhost": true, "127.0.0.1": true, "::1": true,
		"notexample.net": false, "example.org": false, "ns1.whisper.online": false, "2001:db8:1::1": false, "192.0.2.1": false,
	} {
		if inst.Owns(host) != own {
			t.Errorf("Owns(%s) = %v, want %v", host, !own, own)
		}
		err := inst.Refuses(host)
		if (err == nil) != own {
			t.Errorf("Refuses(%s) = %v, want a refusal: %v", host, err, !own)
		}
		if err != nil && (!errors.Is(err, ErrOutside) || !strings.Contains(err.Error(), "installation lab, whose first server is ns1.example.org")) {
			t.Errorf("Refuses(%s) = %v, want one that names the installation", host, err)
		}
	}
	if err := Public().Refuses("files.example.org"); err != nil {
		t.Errorf("the public installation refuses a host: %v", err)
	}
}

// While a configured document is refused, the public installation stands in for it and gets no key: only this machine does.
func TestAStandInGetsNoCredential(t *testing.T) {
	in := InProfile(filepath.Join(t.TempDir(), "absent.yaml"))
	if in.Warning != "" || in.Refuses("ns1.whisper.online") != nil {
		t.Fatalf("an account with no document is in the public installation: %+v", in)
	}
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("installation: { name: lab }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	in = InProfile(bad)
	if in.Owns("ns1.whisper.online") || in.Owns("2a04:2a01::1") || !in.Owns("localhost") { // agent block: the public one, not the stand-in's
		t.Errorf("the stand-in owns more than this machine: %+v", in)
	}
	if err := in.Refuses("ns1.whisper.online"); !errors.Is(err, ErrOutside) || !strings.Contains(err.Error(), "base_domain is required") {
		t.Errorf("refusal = %v, want one that says what is wrong with the document", err)
	}
	if err := in.Refuses("localhost"); err != nil {
		t.Errorf("this machine is refused: %v", err)
	}
}

// Document names the file an account chose itself, by the environment or by enrolment, and nothing else.
func TestDocumentIsTheAccountsOwnChoice(t *testing.T) {
	doc := filepath.Join(t.TempDir(), "my lab.yaml")
	if err := os.WriteFile(doc, []byte(smallDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	for how, c := range map[string]struct {
		inst Installation
		want string
	}{
		"environment": {resolve(doc, "", ""), doc},
		"enrolment":   {InProfile(doc), doc},
		"managed":     {resolve("", "", doc), ""},
		"public":      {Public(), ""},
	} {
		if got := c.inst.Document(); got != c.want {
			t.Errorf("%s: document %q, want %q", how, got, c.want)
		}
	}
}

// Every key that is there and wrong is refused by its own name.
func TestARefusalNamesTheKey(t *testing.T) {
	for _, c := range []struct{ network, rest, want string }{
		{"service_prefix: banana", "", "network.service_prefix"},
		{"infra_prefix: banana", "", "network.infra_prefix"},
		{"nat64_prefix: banana", "", "network.nat64_prefix"},
		{"asn: 1", "hosts: { rdap: nodot }", "hosts.rdap"},
		{"asn: 1", "hosts: { doh: -bad.example.net }", "hosts.doh"},
		{"asn: 1", "hosts: { doh: \"a b.example.net\" }", "hosts.doh"},
		{"asn: 1", "dns: { nameservers: [{ name: a..example.net }] }", "dns.nameservers"},
	} {
		doc := "installation: { base_domain: example.net }\nnetwork: { agent_prefix: 2001:db8:a000::/35, " + c.network + " }\n" + c.rest + "\n"
		if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %s: %v, want a refusal that names %s", c.network, c.rest, err, c.want)
		}
	}
	// A nameserver without a name is passed over, and an asdot number that is none is not known.
	inst, err := Parse([]byte("installation: { base_domain: example.net }\nnetwork: { agent_prefix: 2001:db8:a000::/35, asn: \"1.x\" }\ndns: { nameservers: [{ v4: [] }] }\n"))
	if err != nil || inst.ASN != 0 || inst.Backend() != "ns1.example.net" {
		t.Errorf("%+v %v", inst, err)
	}
}

// Nothing is stated, nothing is made up: the zero installation has no backend and reserves nothing.
func TestTheZeroInstallationHasNothing(t *testing.T) {
	var none Installation
	if none.Backend() != "" || len(none.Backends()) != 0 || len(none.ReservedPrefixes()) != 0 || none.IsPublic() {
		t.Fatalf("backend %q, reserved %v", none.Backend(), none.ReservedPrefixes())
	}
}

// A document that cannot be written is an error, and leaves no half-written file behind.
func TestSaveSaysWhenItCannotWrite(t *testing.T) {
	testenv.HermeticHome(t)
	if _, err := Save([]byte(smallDoc + "#" + strings.Repeat("x", maxDocBytes))); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("an oversized document: %v", err)
	}
	// A folder that is not empty stands where the file goes: it can be neither replaced nor removed.
	if err := os.MkdirAll(filepath.Join(UserFile(), "in-the-way"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, doc := range []string{smallDoc, PublicName} {
		if _, err := Save([]byte(doc)); err == nil {
			t.Errorf("Save(%.20q) reports success", doc)
		}
	}
	left, err := os.ReadDir(filepath.Dir(UserFile()))
	if err != nil || len(left) != 1 {
		t.Errorf("left behind: %v %v", left, err)
	}
}

// With no home folder known, the enrolment file is looked for below the current one.
func TestUserFileWithoutAHome(t *testing.T) {
	testenv.NoHome(t)
	if got, want := UserFile(), filepath.Join(".config", "whisper", "installation.yaml"); got != want {
		t.Errorf("user file = %s, want %s", got, want)
	}
}

// The rule for where a key may go: nowhere outside the installation it belongs to.
func TestWhereAKeyMayGo(t *testing.T) {
	lab, err := Parse([]byte(smallDoc + "dns: { nameservers: [a.example.org] }\nhosts: { rdap: whois.example.org, doh: q.example.org }\n"))
	if err != nil {
		t.Fatal(err)
	}
	refused := Public()
	refused.Warning = "the env installation document was refused"
	here := []string{"localhost", "127.0.0.1", "::1", "[::1]"}
	public := []string{"whisper.online", "graph.whisper.online", "2a04:2a01::1", "2a04:2a00::53"} // agent block: the public installation's own
	for _, c := range []struct {
		name          string
		inst          Installation
		takes, denies []string
	}{
		{"public", Public(), slices.Concat(here, public, []string{"whisper.security", "example.com", "192.0.2.1"}), nil},
		{"another", lab,
			slices.Concat(here, []string{"example.net", "Control.Example.NET.", "a.example.org", "whois.example.org", "q.example.org", "2001:db8:a000::1", "[2001:db8:a000::1]"}),
			slices.Concat(public, []string{"", "notexample.net", "example.net.example.com", "b.example.org", "2001:db8:c000::1", "192.0.2.1"})},
		{"a refused document", refused, here, slices.Concat(public, []string{"", "rdap.whisper.online", "doh.whisper.online", "ns1.whisper.online", "example.net"})},
	} {
		for _, host := range c.takes {
			if err := c.inst.Refuses(host); err != nil {
				t.Errorf("%s: %q is refused: %v", c.name, host, err)
			}
		}
		for _, host := range c.denies {
			err := c.inst.Refuses(host)
			if !errors.Is(err, ErrOutside) {
				t.Errorf("%s: %q gives %v, want ErrOutside", c.name, host, err)
				continue
			}
			why := "installation lab, whose first server is a.example.org"
			if c.inst.Warning != "" {
				why = c.inst.Warning
			}
			if !strings.Contains(err.Error(), why) {
				t.Errorf("%s: the refusal of %q does not say %q: %v", c.name, host, why, err)
			}
		}
	}
}

func TestInProfileReadsTheAccountsOwnFile(t *testing.T) {
	t.Setenv(EnvVar, PublicName) // the environment is this process's, not that account's
	SetManagedPath("")
	t.Cleanup(func() { SetManagedPath("") })
	dir := t.TempDir()
	file := filepath.Join(dir, "installation.yaml")

	if got := InProfile(file); !got.Same(Public()) || got.Warning != "" || got.Document() != "" {
		t.Fatalf("no file: %+v, want the public installation", got)
	}
	if err := os.WriteFile(file, []byte(smallDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	got := InProfile(file)
	if got.Name != "lab" || got.Warning != "" || got.Document() != file {
		t.Fatalf("a file: %+v from %q", got, got.Document())
	}
	copied, err := Load(file)
	if err != nil || !got.Same(copied) || got.Same(Public()) {
		t.Fatalf("the same values from two places are the same installation: %+v, %v", copied, err)
	}
	SetManagedPath(file)
	if got := InProfile(filepath.Join(dir, "absent.yaml")); got.Name != "lab" || got.Document() != "" {
		t.Fatalf("the managed document is every account's: %+v from %q", got, got.Document())
	}
	SetManagedPath("")
	// A directory under that name cannot be read as a file by any account, on any system.
	if got := InProfile(dir); !got.IsPublic() || !strings.Contains(got.Warning, dir) || got.Refuses("graph.whisper.online") == nil {
		t.Fatalf("an unreadable file: %+v, want no key to go anywhere", got)
	}
}

func TestTheDoHHost(t *testing.T) {
	for hosts, want := range map[string]string{
		"":                               "doh.example.net",
		"hosts: { rdap: r.example.org }": "doh.example.net",
		"hosts: { doh: Q.Example.org. }": "q.example.org",
	} {
		if inst, err := Parse([]byte(smallDoc + hosts)); err != nil || inst.DoHHost != want {
			t.Errorf("%q: DoH host %q (%v), want %q", hosts, inst.DoHHost, err, want)
		}
	}
	for _, key := range []string{"doh", "rdap"} {
		_, err := Parse([]byte(smallDoc + "hosts: { " + key + ": \"no host\" }"))
		if err == nil || !strings.Contains(err.Error(), "hosts."+key+` "no host" is not a host name`) {
			t.Errorf("hosts.%s that is no host name: %v", key, err)
		}
	}
}
