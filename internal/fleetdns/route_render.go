// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package fleetdns

import (
	"encoding/json"
	"errors"
	"net"
	"strings"
)

// route_render.go holds every platform's parsing and rendering as pure functions, so they are
// tested on every OS; the build-tagged files only read and write.

// The local listener's address per platform. Fixed, never chosen at run time: the OS route points
// at it for as long as the service is installed, and a stopped CLI must leave the route pointing
// at a loopback port nothing holds, so the query fails on the host and never reaches an upstream.
const (
	// DarwinListen is 127.0.0.1 on a high port; a macOS resolver file names the port.
	DarwinListen = "127.0.0.1:53153"
	// WindowsListen is a loopback address of its own on port 53, because a name resolution policy
	// rule names a server address and no port. All of 127/8 is loopback on Windows.
	WindowsListen = "127.77.53.1:53"
	// LinuxListen is where a Linux member listens; see routeUnsupportedNote.
	LinuxListen = "127.0.0.1:53153"
)

// ParseResolvConfSearch returns the search list of a resolv.conf: the last search or domain line
// wins, as the resolver itself reads it.
func ParseResolvConfSearch(content string) []string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], ";") {
			continue
		}
		switch f[0] {
		case "search":
			out = append([]string(nil), f[1:]...)
		case "domain":
			out = []string{f[1]}
		}
	}
	return out
}

// DarwinEvidence builds the evidence from the files of /etc/resolver (name to content) and
// /etc/resolv.conf. A resolver file is a route for the domain it is named after.
func DarwinEvidence(files map[string]string, resolvConf string) Evidence {
	ev := Evidence{SearchDomains: ParseResolvConfSearch(resolvConf)}
	for name, content := range files {
		if strings.HasPrefix(name, ".") {
			continue
		}
		ev.Routes = append(ev.Routes, ExistingRoute{
			Domain: name,
			Source: "/etc/resolver/" + name,
			Ours:   strings.Contains(content, Marker),
		})
	}
	return ev
}

// DarwinResolverFile is the content of /etc/resolver/<domain> for a listener at addr.
func DarwinResolverFile(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	return "# " + Marker + ": written by whisper, removed when the whale service is uninstalled.\n" +
		"# Fleet names answer only while whisper runs; otherwise this lookup fails on this host.\n" +
		"nameserver " + host + "\n" +
		"port " + port + "\n", nil
}

// nrptRule is one row of Get-DnsClientNrptRule as ConvertTo-Json renders it.
type nrptRule struct {
	Name      string `json:"Name"`
	Namespace any    `json:"Namespace"`
	Comment   string `json:"Comment"`
}

// WindowsEvidence builds the evidence from Get-DnsClientNrptRule and the suffix search list, both
// as ConvertTo-Json output. ConvertTo-Json renders one object without the surrounding array and an
// empty result as nothing at all; both are read.
func WindowsEvidence(nrptJSON, suffixJSON string) (Evidence, error) {
	var ev Evidence
	rules, err := decodeOneOrMany[nrptRule](nrptJSON)
	if err != nil {
		return ev, errors.New("the name resolution policy rules could not be read")
	}
	for _, r := range rules {
		for _, ns := range stringsOf(r.Namespace) {
			src := "name resolution policy rule " + r.Name
			ev.Routes = append(ev.Routes, ExistingRoute{
				Domain: strings.TrimPrefix(ns, "."),
				Source: strings.TrimSpace(src),
				Ours:   strings.Contains(r.Comment, Marker),
			})
		}
	}
	suffixes, err := decodeOneOrMany[string](suffixJSON)
	if err != nil {
		return ev, errors.New("the DNS suffix search list could not be read")
	}
	ev.SearchDomains = suffixes
	return ev, nil
}

// WindowsAddRuleScript is the PowerShell that installs our rule for domain to the listener at ip.
// The domain is canonical (one LDH label plus .internal), so it needs no quoting beyond the
// literal string; it is checked again here so nothing else can reach the script.
func WindowsAddRuleScript(domain, ip string) (string, error) {
	c, ok := CanonicalDomain(domain)
	if !ok || net.ParseIP(ip) == nil {
		return "", errors.New("refusing to render a rule for an unchecked domain or address")
	}
	ns := "." + strings.TrimSuffix(c, ".")
	return "Add-DnsClientNrptRule -Namespace '" + ns + "' -NameServers '" + ip + "' -Comment '" + Marker + "'", nil
}

// WindowsRemoveRuleScript removes our rules for domain, and only ours: it filters on the Comment.
func WindowsRemoveRuleScript(domain string) (string, error) {
	c, ok := CanonicalDomain(domain)
	if !ok {
		return "", errors.New("refusing to render a removal for an unchecked domain")
	}
	ns := "." + strings.TrimSuffix(c, ".")
	return "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq '" + Marker + "' -and $_.Namespace -contains '" +
		ns + "' } | Remove-DnsClientNrptRule -Force", nil
}

// WindowsGatherScript prints the two JSON documents WindowsEvidence reads, separated by a line
// holding only the separator.
const WindowsGatherScript = "Get-DnsClientNrptRule | Select-Object Name,Namespace,Comment | ConvertTo-Json -Compress; " +
	"Write-Output '" + windowsGatherSep + "'; " +
	"(Get-DnsClientGlobalSetting).SuffixSearchList | ConvertTo-Json -Compress"

const windowsGatherSep = "--whisper-fleet-sep--"

// SplitWindowsGather splits the gather script's output into its two documents.
func SplitWindowsGather(out string) (nrpt, suffix string, err error) {
	i := strings.Index(out, windowsGatherSep)
	if i < 0 {
		return "", "", errors.New("the resolver settings could not be read")
	}
	return strings.TrimSpace(out[:i]), strings.TrimSpace(out[i+len(windowsGatherSep):]), nil
}

func decodeOneOrMany[T any](s string) ([]T, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "null" {
		return nil, nil
	}
	if strings.HasPrefix(s, "[") {
		var many []T
		if err := json.Unmarshal([]byte(s), &many); err != nil {
			return nil, err
		}
		return many, nil
	}
	var one T
	if err := json.Unmarshal([]byte(s), &one); err != nil {
		return nil, err
	}
	return []T{one}, nil
}

func stringsOf(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// routeUnsupportedNote is the status line on a platform where this CLI installs no per-domain route.
func routeUnsupportedNote(domain string) string {
	return "names: this CLI installs no per-domain route for " + domain + " on this platform yet; " +
		"fleet names resolve through the whisper proxy (socks5h) and for the box resolver's members"
}
