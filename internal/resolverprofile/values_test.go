// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package resolverprofile

import (
	"strings"
	"testing"
)

func TestCheckValuesAcceptsWhatWeServe(t *testing.T) {
	urls := []string{"", BareDoHURL, t2LinDoH, "https://doh.example.com:8443/tok/dns-query",
		"https://192.0.2.7/dns-query", "https://doh.example.com./{api_key}/dns-query{?dns}"}
	addrs := []string{"", "192.0.2.53", "2001:db8:0:53::42", "::1", "100::", "::ffff:192.0.2.1"}
	domains := []string{"", wbSuffix, "corp.example", "_svc.Corp.example", "lan"}
	for _, u := range urls {
		if err := CheckValues([]string{u}, nil, nil); err != nil {
			t.Errorf("%q refused: %v", u, err)
		}
	}
	for _, a := range addrs {
		if err := CheckValues(nil, []string{a}, nil); err != nil {
			t.Errorf("%q refused: %v", a, err)
		}
	}
	for _, d := range domains {
		if err := CheckValues(nil, nil, []string{d}); err != nil {
			t.Errorf("%q refused: %v", d, err)
		}
	}
}

func TestCheckValuesRefusesTheRest(t *testing.T) {
	for _, u := range []string{
		"http://doh.example.com/dns-query", "doh.example.com", "https://", "https:///dns-query",
		"https://name@doh.example.com/", "https://doh example.com/", "https://doh.example.com/a b",
		"https://doh.example.com/a\nb", "https://doh.example.com/a\x7fb", "https://doh.example.com/a\u2019b",
		"https://a;b.example.com/", "https://a$b.example.com/", "https://(a).example.com/", "https://a'b.example.com/",
		"https://doh.example.com:/", "https://doh.example.com:0/", "https://doh.example.com:70000/", "https://[::1]/", "https://%zz/",
	} {
		err := CheckValues([]string{u}, nil, nil)
		if err == nil {
			t.Errorf("%q accepted", u)
		} else if strings.Contains(err.Error(), "example") {
			t.Errorf("the error repeats the address: %v", err)
		}
	}
	for _, a := range []string{"doh.example.com", "192.0.2.1 192.0.2.2", "192.0.2.1\n", " ::1", "fe80::1%eth0", "fe80::1%a b", "192.0.2.1:53"} {
		if CheckValues(nil, []string{a}, nil) == nil {
			t.Errorf("%q accepted", a)
		}
	}
	for _, d := range []string{"a b.example", "a\nb.example", "a..example", ".example", "-a.example", "a'b.example", "a;b.example",
		"m\u00fcller.example", strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 127) + "example"} {
		if CheckValues(nil, nil, []string{d}) == nil {
			t.Errorf("%q accepted", d)
		}
	}
}

// No system gets a step from a profile with one value that is not plain, to apply or to revert.
func TestRenderRefusesAnUnplainValueOnEverySystem(t *testing.T) {
	const odd = "x y"
	hosts := map[string]Host{"linux": t2HostResolvedCF, "darwin": {}, "windows": {Elevated: true}}
	for goos, h := range hosts {
		for _, mode := range []Mode{ModeDoH, ModeDNS53} {
			good := Profile{Mode: mode, OS: goos, DohTemplate: t2LinDoH, ResolverIPs: []string{pairA, pairB}, SearchDomains: []string{wbSuffix}}
			if r := good.Render(h); len(r.Apply) == 0 || len(r.Revert) == 0 {
				t.Fatalf("%s %s: a plain profile must render: %+v", goos, mode, r)
			}
			for name, change := range map[string]func(*Profile){
				"address":       func(p *Profile) { p.ResolverIPs = []string{odd} },
				"second":        func(p *Profile) { p.ResolverIPs = []string{pairA, "fe80::1%" + odd} },
				"doh host":      func(p *Profile) { p.DohTemplate = "https://" + odd + ".example/dns-query" },
				"doh path":      func(p *Profile) { p.DohTemplate = "https://doh.example/x\ny" },
				"search domain": func(p *Profile) { p.SearchDomains = []string{odd + ".example"} },
				"match domain":  func(p *Profile) { p.MatchDomains = []string{odd + ".example"} },
				"profile":       func(p *Profile) { p.AppleProfileURL = "https://doh.example/" + odd },
			} {
				p := good
				change(&p)
				if r := p.Render(h); len(r.Apply) != 0 || len(r.Revert) != 0 || !strings.Contains(r.Summary, "nothing to run") {
					t.Errorf("%s %s, %s: a plan was rendered: %+v", goos, mode, name, r)
				}
			}
		}
	}
}

// The steps quote their values by themselves too: the renderers are called without Check here.
func TestStepsQuoteTheirValues(t *testing.T) {
	mac := Profile{Mode: ModeDNS53, OS: "darwin", ResolverIPs: []string{pairA, "x y"}}.renderDarwin()
	if !strings.Contains(mac.Apply[1].Shell, `-setdnsservers "$s" `+pairA+` 'x y' || exit 1`) {
		t.Errorf("each address must be one word: %q", mac.Apply[1].Shell)
	}
	win := Profile{Mode: ModeDoH, OS: "windows", DohTemplate: "https://a;b.example/dns-query"}.renderWindows()
	if n := strings.Count(win.Apply[0].Shell, "Resolve-DnsName 'a;b.example' -Type"); n != 2 {
		t.Errorf("the host must be one quoted word in both lookups: %q", win.Apply[0].Shell)
	}
}
