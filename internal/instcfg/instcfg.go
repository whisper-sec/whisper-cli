// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Package instcfg is the installation a client talks to: which backend hosts it reports
// to, and which address blocks are its agents and its infrastructure.
//
// With nothing configured it is the public installation, exactly the values this client
// has always used, so a public client is unchanged. A client can be pointed at another
// installation three ways, each one the same document, the installation.yaml its
// operators already keep (only a few of its keys matter here, and every other key is
// ignored, so the file is never edited down for the client):
//
//   - WHISPER_INSTALLATION, a path to the document or the word "public";
//   - the file enrolment writes, ~/.config/whisper/installation.yaml (`whisper enroll
//     --installation <file>`);
//   - the managed setting InstallationDocument, which a fleet administrator delivers by MDM.
//
// That is also the order of precedence: what a person sets by hand beats the managed
// default, as it does for every other managed setting. A document that cannot be read or
// does not make sense never takes the client down: it falls back to the public
// installation and says why, and `whisper status` prints that reason.
package instcfg

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// EnvVar names the document for this process, or "public".
const EnvVar = "WHISPER_INSTALLATION"

// PublicName is the name the public installation goes by.
const PublicName = "public"

// maxDocBytes bounds what is read. The public profile in full is under 3 KB.
const maxDocBytes = 1 << 20

var (
	publicAgentPrefix   = netip.MustParsePrefix("2a04:2a01::/32")
	publicInfraPrefix   = netip.MustParsePrefix("2a04:2a00::/32")
	publicServicePrefix = netip.MustParsePrefix("2a04:2a01:0:53::/64")
	publicNAT64Prefix   = netip.MustParsePrefix("2a04:2a00:64::/96")
)

const publicASN = 219419

// The agent block's length bounds, the same as the server's: long enough to route, and short
// enough that a /64 service net and the identity space fit below it.
const (
	minAgentBits = 16
	maxAgentBits = 48
)

// Installation is the part of an installation a client needs.
type Installation struct {
	Name        string       `json:"name"`
	BaseDomain  string       `json:"base_domain"`
	Nameservers []string     `json:"nameservers"`
	AgentPrefix netip.Prefix `json:"agent_prefix"`
	// InfraPrefix is the zero Prefix when the installation states none.
	InfraPrefix netip.Prefix `json:"infra_prefix,omitzero"`
	// Service is network.service_prefix, the /64 inside the agent block that holds the
	// installation's own service addresses; derived when the document does not state it.
	Service netip.Prefix `json:"service_prefix,omitzero"`
	// NAT64 is network.nat64_prefix, the /96 the installation's own NAT64 translates for its
	// agents; the zero Prefix when it states none, because then it runs none.
	NAT64 netip.Prefix `json:"nat64_prefix,omitzero"`
	// ASN is network.asn, the AS that announces the agent block, or 0 when it is not known.
	ASN uint32 `json:"asn,omitempty"`
	// RDAPHost is hosts.rdap, rdap.<base> when the document does not state it.
	RDAPHost string `json:"rdap_host"`
	// DoHHost is hosts.doh, doh.<base> when the document does not state it.
	DoHHost string `json:"doh_host"`
	// Source says where the value came from: "built-in", "env <path>", "enrolment <path>"
	// or "managed <path>".
	Source string `json:"source"`
	// Warning is set when a configured document was refused and the public installation
	// is in effect instead. It names the document and the reason.
	Warning string `json:"warning,omitempty"`
}

// Public is the public installation, the client's long-standing values.
func Public() Installation {
	return Installation{
		Name:        PublicName,
		BaseDomain:  "whisper.online",
		Nameservers: []string{"ns1.whisper.online", "ns2.whisper.online"},
		AgentPrefix: publicAgentPrefix,
		InfraPrefix: publicInfraPrefix,
		Service:     publicServicePrefix,
		NAT64:       publicNAT64Prefix,
		ASN:         publicASN,
		RDAPHost:    "rdap.whisper.online",
		DoHHost:     "doh.whisper.online",
		Source:      "built-in",
	}
}

// IsPublic reports whether this is the public installation: its backends and its blocks equal
// the built-in public ones. A document that only calls itself public, with another backend or
// other blocks, is not; where the value came from (Source, Warning) does not matter.
func (i Installation) IsPublic() bool { return i.SameBackends(Public()) }

// SameBackends reports whether a key of the one is good in the other: the same backends and blocks.
func (i Installation) SameBackends(p Installation) bool {
	return i.Name == p.Name && i.BaseDomain == p.BaseDomain && slices.Equal(i.Nameservers, p.Nameservers) &&
		i.AgentPrefix == p.AgentPrefix && i.InfraPrefix == p.InfraPrefix && i.ServicePrefix() == p.ServicePrefix() &&
		i.RDAPHost == p.RDAPHost && i.DoHHost == p.DoHHost
}

// Same reports whether the two state the same values, wherever each was read from. The public
// installation is the same whatever its copy states beside the backends: an older copy says less.
func (i Installation) Same(p Installation) bool {
	return i.SameBackends(p) && (i.IsPublic() || i.NAT64 == p.NAT64 && i.ASN == p.ASN)
}

// Document is the file this installation was read from when that file is this account's own choice, by the environment
// or by enrolment. It is "" for the public installation and for the managed setting, which every account reads itself.
func (i Installation) Document() string {
	if how, path, _ := strings.Cut(i.Source, " "); !i.IsPublic() && (how == "env" || how == "enrolment") {
		return path
	}
	return ""
}

// InProfile is the installation that an account whose enrolment file is userFile is in, with no environment set.
func InProfile(userFile string) Installation {
	mu.Lock()
	defer mu.Unlock()
	return resolve("", userFile, managedPath)
}

// Owns reports whether host is one this installation names: a name under its domain, one of its servers, an address in
// its blocks, or this machine. Nothing but this machine is owned while a configured document is refused (Warning): the
// public installation stands in for it then, and must not be handed the key of another.
func (i Installation) Owns(host string) bool {
	host = strings.Trim(normDomain(host), "[]")
	if a, err := netip.ParseAddr(host); err == nil {
		return a.IsLoopback() || i.Warning == "" && (i.AgentPrefix.Contains(a) || i.InfraPrefix.Contains(a))
	}
	return host == "localhost" || i.Warning == "" &&
		(host == i.RDAPHost || host == i.DoHHost || strings.HasSuffix("."+host, "."+i.BaseDomain) || slices.Contains(i.Nameservers, host))
}

// Refuses is the reason a credential may not go to host, and nil when it may. The public installation, whose services
// have several domains, refuses none.
func (i Installation) Refuses(host string) error {
	if i.IsPublic() && i.Warning == "" || i.Owns(host) {
		return nil
	}
	if i.Warning != "" {
		return fmt.Errorf("%w %s: %s", ErrOutside, host, i.Warning)
	}
	return fmt.Errorf("%w %s: this machine belongs to installation %s, whose first server is %s", ErrOutside, host, i.Name, i.Backend())
}

// ErrOutside is a credential on its way to a host outside the installation.
var ErrOutside = errors.New("no key is sent to")

// Backend is the host the client reports to first: the installation's first nameserver.
func (i Installation) Backend() string {
	if len(i.Nameservers) == 0 {
		return ""
	}
	return i.Nameservers[0]
}

// Backends are the https bases the client falls back through, in order. The nameservers
// are the installation's active/active pair, so the first that answers wins.
func (i Installation) Backends() []string {
	out := make([]string, 0, len(i.Nameservers))
	for _, n := range i.Nameservers {
		out = append(out, "https://"+n)
	}
	return out
}

// RDAPURL is the installation's RDAP base, which also answers keyless identity checks.
func (i Installation) RDAPURL() string { return "https://" + i.RDAPHost }

// MonitorURLs are the monitor streams, one per backend, tried in rotation.
func (i Installation) MonitorURLs() []string {
	out := i.Backends()
	for k := range out {
		out[k] += "/monitor/stream"
	}
	return out
}

// ServicePrefix is the /64 inside the agent block that holds the installation's own
// service addresses (the agent-plane resolvers): network.service_prefix when the document
// states it, otherwise the agent block's network with bits 48 to 63 set to 0x0053, as the
// server derives it. It is never handed to an agent. For the public installation it is
// 2a04:2a01:0:53::/64.
func (i Installation) ServicePrefix() netip.Prefix {
	if i.Service.IsValid() {
		return i.Service
	}
	return deriveService(i.AgentPrefix)
}

func deriveService(agent netip.Prefix) netip.Prefix {
	b := agent.Masked().Addr().As16()
	b[6], b[7] = 0x00, 0x53
	for k := 8; k < 16; k++ {
		b[k] = 0
	}
	return netip.PrefixFrom(netip.AddrFrom16(b), 64)
}

// ReservedPrefixes are the blocks that are infrastructure rather than agents: the stated
// infra block, when there is one, and the service block the server never hands to a tenant.
// That is the rule the server's agent plane applies: the /48 that holds the service /64, or,
// for a /48 agent block (whose only /48 is the whole plane), the service /64 itself. For the
// public installation that is 2a04:2a00::/32 and 2a04:2a01::/48, the values the sensor has
// always used.
func (i Installation) ReservedPrefixes() []netip.Prefix {
	var out []netip.Prefix
	if i.InfraPrefix.IsValid() {
		out = append(out, i.InfraPrefix)
	}
	svc := i.ServicePrefix()
	if !i.AgentPrefix.IsValid() || !svc.IsValid() || !i.AgentPrefix.Contains(svc.Addr()) {
		return out
	}
	widen := 64
	if i.AgentPrefix.Bits() < 48 {
		widen = 48
	}
	return append(out, netip.PrefixFrom(svc.Addr(), widen).Masked())
}

// AgentPlaneResolvers are the two resolver addresses inside the service /64: ::1 and its
// bit-64 twin, 8000::1. For the public installation they are 2a04:2a01:0:53::1 and
// 2a04:2a01:0:53:8000::1.
func (i Installation) AgentPlaneResolvers() []netip.Addr {
	base := i.ServicePrefix().Addr().As16()
	one := base
	one[15] = 1
	twin := one
	twin[8] = 0x80
	return []netip.Addr{netip.AddrFrom16(one), netip.AddrFrom16(twin)}
}

// OfficeResolver is the infra block's ::53 (2a04:2a00::53 for the public installation),
// and false when the installation states no infra block.
func (i Installation) OfficeResolver() (netip.Addr, bool) {
	if !i.InfraPrefix.IsValid() {
		return netip.Addr{}, false
	}
	b := i.InfraPrefix.Masked().Addr().As16()
	b[15] = 0x53
	return netip.AddrFrom16(b), true
}

// --- the document ---------------------------------------------------------------------

// ReadDocument reads an installation document from a file, bounded: a regular file of at
// most 1 MiB. A FIFO, a device or a directory is refused before it is opened for reading,
// so a path pointing at one can never hang the client or feed it without end.
func ReadDocument(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (%s)", path, describeMode(st.Mode()))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The name may have been swapped between the two looks; what was opened is what counts.
	if ost, err := f.Stat(); err != nil || !ost.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxDocBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(buf) > maxDocBytes {
		return nil, fmt.Errorf("%s: larger than %d bytes, which no installation document is", path, maxDocBytes)
	}
	return buf, nil
}

func describeMode(m os.FileMode) string {
	switch {
	case m.IsDir():
		return "a directory"
	case m&os.ModeNamedPipe != 0:
		return "a named pipe"
	case m&os.ModeSocket != 0:
		return "a socket"
	case m&os.ModeDevice != 0:
		return "a device"
	}
	return "mode " + m.String()
}

// Load reads the document at path.
func Load(path string) (Installation, error) {
	buf, err := ReadDocument(path)
	if err != nil {
		return Installation{}, err
	}
	inst, err := Parse(buf)
	if err != nil {
		return Installation{}, fmt.Errorf("%s: %w", path, err)
	}
	return inst, nil
}

// Parse reads an installation document: installation.yaml itself, or the same keys as
// JSON. It is liberal in the forms it takes (kebab-case or snake_case keys, a trailing
// dot on a name, a nameserver as a bare name or as a map with a name, a block written
// with host bits) and strict about meaning: a base domain and an agent block are required,
// the agent block must be IPv6, and the infra block must not overlap it.
func Parse(data []byte) (Installation, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return Installation{}, fmt.Errorf("not a YAML or JSON document: %v", err)
	}
	if root.Kind == 0 || len(root.Content) == 0 {
		return Installation{}, errors.New("the document is empty")
	}
	top := root.Content[0]
	if top.Kind != yaml.MappingNode {
		return Installation{}, errors.New("the document is not a map of sections")
	}
	inst := Installation{}
	sec := section(top, "installation")
	inst.BaseDomain = normDomain(scalar(sec, "base_domain"))
	if inst.BaseDomain == "" {
		return Installation{}, errors.New("installation.base_domain is required")
	}
	if !validDomain(inst.BaseDomain) {
		return Installation{}, fmt.Errorf("installation.base_domain %q is not a domain name", inst.BaseDomain)
	}
	inst.Name = strings.TrimSpace(scalar(sec, "name"))
	if inst.Name == "" {
		inst.Name = inst.BaseDomain
	}
	net := section(top, "network")
	ap, err := normPrefix(scalar(net, "agent_prefix"), "network.agent_prefix")
	if err != nil {
		return Installation{}, err
	}
	if !ap.IsValid() {
		return Installation{}, errors.New("network.agent_prefix is required")
	}
	if !ap.Addr().Is6() {
		return Installation{}, fmt.Errorf("network.agent_prefix %s is not an IPv6 block; agents are IPv6 /128s", ap)
	}
	if ap.Bits() < minAgentBits || ap.Bits() > maxAgentBits {
		return Installation{}, fmt.Errorf("network.agent_prefix %s is a /%d; the agent prefix is a /%d to a /%d, so a /64 service net and the identity space fit below it",
			ap, ap.Bits(), minAgentBits, maxAgentBits)
	}
	inst.AgentPrefix = ap
	sp, err := normPrefix(scalar(net, "service_prefix"), "network.service_prefix")
	if err != nil {
		return Installation{}, err
	}
	if !sp.IsValid() {
		sp = deriveService(ap)
	}
	if !sp.Addr().Is6() || sp.Bits() != 64 {
		return Installation{}, fmt.Errorf("network.service_prefix %s is not a /64; the service prefix is exactly a /64", sp)
	}
	if !ap.Contains(sp.Addr()) {
		return Installation{}, fmt.Errorf("network.service_prefix %s is outside network.agent_prefix %s", sp, ap)
	}
	inst.Service = sp
	ip, err := normPrefix(scalar(net, "infra_prefix"), "network.infra_prefix")
	if err != nil {
		return Installation{}, err
	}
	if ip.IsValid() && ip.Overlaps(ap) {
		return Installation{}, fmt.Errorf("network.infra_prefix %s overlaps network.agent_prefix %s", ip, ap)
	}
	inst.InfraPrefix = ip
	n64, err := normPrefix(scalar(net, "nat64_prefix"), "network.nat64_prefix")
	if err != nil {
		return Installation{}, err
	}
	if n64.IsValid() {
		if n64.Bits() != 96 || n64.Addr().As16()[8] != 0 || n64.Addr().Is4In6() {
			return Installation{}, fmt.Errorf("network.nat64_prefix %s is not a NAT64 prefix; it is a /96 with bits 64 to 71 zero (RFC 6052)", n64)
		}
		if n64.Overlaps(ap) {
			return Installation{}, fmt.Errorf("network.nat64_prefix %s overlaps network.agent_prefix %s", n64, ap)
		}
	}
	inst.NAT64 = n64
	inst.ASN = asNumber(scalar(net, "asn"))
	for _, n := range list(section(top, "dns"), "nameservers") {
		name := ""
		switch n.Kind {
		case yaml.ScalarNode:
			name = n.Value
		case yaml.MappingNode:
			name = scalar(n, "name")
		}
		name = normDomain(name)
		if name == "" {
			continue
		}
		if !validDomain(name) {
			return Installation{}, fmt.Errorf("dns.nameservers: %q is not a host name", name)
		}
		inst.Nameservers = append(inst.Nameservers, name)
	}
	if len(inst.Nameservers) == 0 {
		inst.Nameservers = []string{"ns1." + inst.BaseDomain, "ns2." + inst.BaseDomain}
	}
	inst.RDAPHost = normDomain(scalar(section(top, "hosts"), "rdap"))
	if inst.RDAPHost == "" {
		inst.RDAPHost = "rdap." + inst.BaseDomain
	} else if !validDomain(inst.RDAPHost) {
		return Installation{}, fmt.Errorf("hosts.rdap %q is not a host name", inst.RDAPHost)
	}
	inst.DoHHost = normDomain(scalar(section(top, "hosts"), "doh"))
	if inst.DoHHost == "" {
		inst.DoHHost = "doh." + inst.BaseDomain
	} else if !validDomain(inst.DoHHost) {
		return Installation{}, fmt.Errorf("hosts.doh %q is not a host name", inst.DoHHost)
	}
	// A copy of the public document saved before it stated its NAT64 is still the public one.
	if inst.IsPublic() && !inst.NAT64.IsValid() {
		inst.NAT64 = publicNAT64Prefix
	}
	return inst, nil
}

// asNumber reads an AS number in the forms the document may use: 64500, AS64500, or asdot 1.10.
// Anything else is 0, not known. The number is only ever shown or asked about, so a bad one is
// no reason to refuse the document and with it the installation's own backends.
func asNumber(s string) uint32 {
	s = strings.TrimSpace(s)
	if len(s) > 2 && strings.EqualFold(s[:2], "as") {
		s = s[2:]
	}
	if hi, lo, dot := strings.Cut(s, "."); dot {
		h, err1 := strconv.ParseUint(hi, 10, 16)
		l, err2 := strconv.ParseUint(lo, 10, 16)
		if err1 != nil || err2 != nil {
			return 0
		}
		return uint32(h<<16 | l)
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

// normKey is the liberal key form: case and kebab-case fold to snake_case.
func normKey(k string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "-", "_")
}

func lookup(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for k := 0; k+1 < len(m.Content); k += 2 {
		if normKey(m.Content[k].Value) == key {
			return m.Content[k+1]
		}
	}
	return nil
}

func section(m *yaml.Node, key string) *yaml.Node {
	n := lookup(m, key)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	return n
}

func scalar(m *yaml.Node, key string) string {
	n := lookup(m, key)
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

func list(m *yaml.Node, key string) []*yaml.Node {
	n := lookup(m, key)
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	return n.Content
}

func normDomain(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// validDomain accepts LDH labels (an underscore too, as service labels use) with a dot
// between at least two of them. Internationalised names reach it in their A-label form.
func validDomain(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// normPrefix parses a block, taking it with host bits set as the network it names.
func normPrefix(s, key string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%s %q is not an address block (want, e.g., 2001:db8::/32)", key, s)
	}
	return p.Masked(), nil
}

// --- resolution -----------------------------------------------------------------------

var (
	mu          sync.Mutex
	managedPath string
	cached      *Installation
)

// UserFile is where enrolment writes the document: $HOME/.config/whisper/installation.yaml,
// beside the key and agent files.
func UserFile() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".config", "whisper", "installation.yaml")
	}
	return filepath.Join(home, ".config", "whisper", "installation.yaml")
}

// SetManagedPath installs the managed setting's path (empty for none). The root command
// calls it once, before any subcommand asks for the installation.
func SetManagedPath(p string) {
	mu.Lock()
	defer mu.Unlock()
	managedPath = p
	cached = nil
}

// Reset forgets the resolved installation, so the next Current reads again. Enrolment
// calls it after writing the document.
func Reset() {
	mu.Lock()
	defer mu.Unlock()
	cached = nil
}

// Current is the installation in effect for this process, resolved once.
func Current() Installation {
	mu.Lock()
	defer mu.Unlock()
	if cached == nil {
		v := resolve(os.Getenv(EnvVar), UserFile(), managedPath)
		cached = &v
	}
	return *cached
}

// AgentPrefix is the current installation's agent block.
func AgentPrefix() netip.Prefix { return Current().AgentPrefix }

// resolve applies the precedence: the environment, then the enrolment file, then the
// managed setting, then the public installation.
func resolve(env, userFile, managed string) Installation {
	if env = strings.TrimSpace(env); env != "" {
		if strings.EqualFold(env, PublicName) {
			p := Public()
			p.Source = "env " + EnvVar + "=" + PublicName
			return p
		}
		return loadOrPublic(env, "env")
	}
	if userFile != "" {
		if _, err := os.Stat(userFile); err == nil {
			return loadOrPublic(userFile, "enrolment")
		}
	}
	if managed != "" {
		return loadOrPublic(managed, "managed")
	}
	return Public()
}

func loadOrPublic(path, how string) Installation {
	inst, err := Load(path)
	if err != nil {
		p := Public()
		p.Warning = fmt.Sprintf("the %s installation document was refused (%v); the public installation is in effect", how, err)
		return p
	}
	inst.Source = how + " " + path
	return inst
}

// Save writes doc, after checking it parses, to the enrolment file, atomically and
// readable by all (it carries no secret: installation.yaml is refused by its own
// validator if it does). Passing the word "public" removes the file instead.
func Save(doc []byte) (Installation, error) {
	path := UserFile()
	if strings.EqualFold(strings.TrimSpace(string(doc)), PublicName) {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return Installation{}, err
		}
		Reset()
		return Public(), nil
	}
	if len(doc) > maxDocBytes {
		return Installation{}, fmt.Errorf("larger than %d bytes, which no installation document is", maxDocBytes)
	}
	inst, err := Parse(doc)
	if err != nil {
		return Installation{}, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return Installation{}, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".installation-*.yaml")
	if err != nil {
		return Installation{}, err
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(doc)
	cerr := tmp.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmpName, 0o644)
	}
	if werr == nil {
		werr = os.Rename(tmpName, path)
	}
	if werr != nil {
		_ = os.Remove(tmpName)
		return Installation{}, werr
	}
	Reset()
	inst.Source = "enrolment " + path
	return inst, nil
}
