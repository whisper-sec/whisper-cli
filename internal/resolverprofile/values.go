// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package resolverprofile

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// CheckValues is the one rule for a value that ends up in a system's DNS settings, whatever it was
// read from: the control plane's answer, the saved state, or a caller's profile. An https address is
// printable ASCII with a plain host name and an optional port; a resolver address is an IP literal
// without a zone; a domain is a DNS name. An empty value is "not set" and passes. The error never
// repeats an https address, because its path can carry a device token.
func CheckValues(httpsURLs, addresses, domains []string) error {
	for _, u := range httpsURLs {
		if u == "" {
			continue
		}
		if err := checkHTTPS(u); err != nil {
			return err
		}
	}
	for _, a := range addresses {
		if a == "" {
			continue
		}
		if ip, err := netip.ParseAddr(a); err != nil || ip.Zone() != "" {
			return fmt.Errorf("the resolver address %q is not a plain IP address", a)
		}
	}
	for _, d := range domains {
		if d != "" && !isDNSName(d) {
			return fmt.Errorf("the domain %q is not a DNS name", d)
		}
	}
	return nil
}

// Check applies CheckValues to every value of the profile that a plan writes.
func (p Profile) Check() error {
	domains := p.searchDomains()
	for _, d := range p.matchDomains() {
		if d != "." {
			domains = append(domains, strings.TrimSuffix(d, "."))
		}
	}
	return CheckValues([]string{p.DohTemplate, p.AppleProfileURL}, p.resolverIPs(), domains)
}

func checkHTTPS(s string) error {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return errors.New("the DNS-over-HTTPS address holds a space, a line break or a character outside ASCII")
		}
	}
	// The parser's own error repeats the address, so it is not passed on.
	u, err := url.Parse(s)
	if err != nil || !strings.HasPrefix(s, "https://") || u.User != nil {
		return errors.New("the DNS-over-HTTPS address is not a plain https address")
	}
	host := u.Host
	if name, port, found := strings.Cut(host, ":"); found {
		if n, perr := strconv.ParseUint(port, 10, 16); perr != nil || n == 0 {
			return errors.New("the DNS-over-HTTPS address has a port that is not a number from 1 to 65535")
		}
		host = name
	}
	if !isDNSName(strings.TrimSuffix(host, ".")) {
		return errors.New("the DNS-over-HTTPS address has a host that is not a plain name")
	}
	return nil
}

// isDNSName reports whether s is a host or domain name: labels of letters, digits, hyphens and
// underscores (service labels use them), 253 characters at most. An internationalised name is
// written in its A-label form.
func isDNSName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}
