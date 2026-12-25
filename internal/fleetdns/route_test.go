// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package fleetdns

import (
	"strings"
	"testing"
)

// The route half of members-only names: a host whose resolver already routes or searches
// <fleet>.internal enrols, keeps its existing route untouched, and reports the conflict; the
// install never overwrites a route it did not create.

func TestAFreeDomainIsRouted(t *testing.T) {
	d := Decide([]string{"acme.internal"}, Evidence{})
	if len(d) != 1 || !d[0].Install || d[0].State != StateRouted || d[0].Domain != "acme.internal" {
		t.Fatalf("want one install, got %+v", d)
	}
}

func TestAnExistingRouteOfSomebodyElsesIsAConflictAndIsLeftAlone(t *testing.T) {
	for _, existing := range []string{"acme.internal", "ACME.internal.", "db.acme.internal", "internal"} {
		ev := Evidence{Routes: []ExistingRoute{{Domain: existing, Source: "/etc/resolver/" + existing}}}
		d := Decide([]string{"acme.internal"}, ev)
		if d[0].Install || d[0].State != StateConflict {
			t.Fatalf("a route for %s must block ours: %+v", existing, d)
		}
		if !strings.Contains(d[0].Note, "acme.internal is already used on this host") ||
			!strings.Contains(d[0].Note, "untouched") {
			t.Fatalf("the note must say what whale status says: %q", d[0].Note)
		}
	}
}

func TestOurOwnRouteIsNotAConflict(t *testing.T) {
	ev := Evidence{Routes: []ExistingRoute{{Domain: "acme.internal", Ours: true}}}
	if d := Decide([]string{"acme.internal"}, ev); !d[0].Install {
		t.Fatalf("our own route is ours to keep: %+v", d)
	}
}

func TestASearchDomainUnderTheFleetDomainIsAConflict(t *testing.T) {
	for _, s := range []string{"acme.internal", "site.acme.internal"} {
		d := Decide([]string{"acme.internal"}, Evidence{SearchDomains: []string{"corp.example", s}})
		if d[0].State != StateConflict || !strings.Contains(d[0].Note, "search domain") {
			t.Fatalf("search domain %s must conflict: %+v", s, d)
		}
	}
}

func TestAnUnrelatedRouteOrSearchDomainIsNoConflict(t *testing.T) {
	ev := Evidence{
		SearchDomains: []string{"example.com", "acme.internal.example"},
		Routes:        []ExistingRoute{{Domain: "other.internal"}, {Domain: "local"}, {Domain: ""}},
	}
	if d := Decide([]string{"acme.internal"}, ev); !d[0].Install {
		t.Fatalf("nothing here uses acme.internal: %+v", d)
	}
}

func TestUnreadEvidenceInstallsNothing(t *testing.T) {
	d := Decide([]string{"acme.internal"}, Evidence{Unread: "/etc/resolver"})
	if d[0].Install || d[0].State != StateUnknown {
		t.Fatalf("a failed read is never rendered as no conflict: %+v", d)
	}
}

func TestMalformedDomainsAreSkipped(t *testing.T) {
	if d := Decide([]string{"", "a b.internal", "internal"}, Evidence{}); len(d) != 0 {
		t.Fatalf("nothing to decide for malformed domains: %+v", d)
	}
}

func TestStaleListsOnlyOurRoutesForDomainsThatStoppedAnswering(t *testing.T) {
	ev := Evidence{Routes: []ExistingRoute{
		{Domain: "old.internal", Ours: true},
		{Domain: "acme.internal", Ours: true},
		{Domain: "theirs.internal"},
	}}
	s := Stale([]string{"acme.internal"}, ev)
	if len(s) != 1 || s[0].Domain != "old.internal" {
		t.Fatalf("only our stale route goes: %+v", s)
	}
}

func TestDarwinEvidenceMarksOnlyOurFilesAsOurs(t *testing.T) {
	ours, err := DarwinResolverFile(DarwinListen)
	if err != nil {
		t.Fatal(err)
	}
	ev := DarwinEvidence(map[string]string{
		"acme.internal": ours,
		"corp.internal": "nameserver 10.0.0.1\n",
		".DS_Store":     "",
	}, "search example.com\n")
	if len(ev.Routes) != 2 {
		t.Fatalf("hidden files are not routes: %+v", ev.Routes)
	}
	for _, r := range ev.Routes {
		if (r.Domain == "acme.internal") != r.Ours {
			t.Fatalf("ownership wrong for %+v", r)
		}
	}
	if len(ev.SearchDomains) != 1 || ev.SearchDomains[0] != "example.com" {
		t.Fatalf("search list: %v", ev.SearchDomains)
	}
}

func TestTheDarwinResolverFileNamesTheListenerAndCarriesTheMarker(t *testing.T) {
	c, err := DarwinResolverFile("127.0.0.1:53153")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{Marker, "nameserver 127.0.0.1\n", "port 53153\n"} {
		if !strings.Contains(c, want) {
			t.Fatalf("missing %q in\n%s", want, c)
		}
	}
	if _, err := DarwinResolverFile("no-port"); err == nil {
		t.Fatal("an address without a port must be refused")
	}
}

func TestResolvConfSearchIsReadAsTheResolverReadsIt(t *testing.T) {
	got := ParseResolvConfSearch("# c\nnameserver ::1\nsearch a.example b.internal\ndomain ignored.example\nsearch c.internal\n")
	if len(got) != 1 || got[0] != "c.internal" {
		t.Fatalf("the last search or domain line wins: %v", got)
	}
}

func TestWindowsEvidenceReadsOneRuleManyRulesAndNone(t *testing.T) {
	one := `{"Name":"{A}","Namespace":".corp.internal","Comment":""}`
	many := `[{"Name":"{A}","Namespace":[".acme.internal"],"Comment":"whisper fleet names"},` +
		`{"Name":"{B}","Namespace":".x.internal","Comment":"theirs"}]`
	ev, err := WindowsEvidence(one, `"a.example"`)
	if err != nil || len(ev.Routes) != 1 || ev.Routes[0].Domain != "corp.internal" || ev.Routes[0].Ours {
		t.Fatalf("one rule: %+v %v", ev, err)
	}
	if len(ev.SearchDomains) != 1 || ev.SearchDomains[0] != "a.example" {
		t.Fatalf("one suffix: %v", ev.SearchDomains)
	}
	ev, err = WindowsEvidence(many, `["a.example","b.example"]`)
	if err != nil || len(ev.Routes) != 2 || !ev.Routes[0].Ours || ev.Routes[1].Ours {
		t.Fatalf("many rules: %+v %v", ev, err)
	}
	ev, err = WindowsEvidence("", "")
	if err != nil || len(ev.Routes) != 0 || len(ev.SearchDomains) != 0 {
		t.Fatalf("none: %+v %v", ev, err)
	}
	if _, err := WindowsEvidence("{not json", ""); err == nil {
		t.Fatal("unreadable rules must be an error, never an empty table")
	}
}

func TestWindowsScriptsAreRenderedOnlyForCanonicalDomains(t *testing.T) {
	s, err := WindowsAddRuleScript("Acme.internal", "127.77.53.1")
	if err != nil || !strings.Contains(s, "-Namespace '.acme.internal'") || !strings.Contains(s, "-Comment '"+Marker+"'") {
		t.Fatalf("add script: %q %v", s, err)
	}
	for _, bad := range []string{"acme'; Remove-Item C:\\ -Recurse; '.internal", "a b", ""} {
		if _, err := WindowsAddRuleScript(bad, "127.77.53.1"); err == nil {
			t.Fatalf("%q must never reach a script", bad)
		}
		if _, err := WindowsRemoveRuleScript(bad); err == nil {
			t.Fatalf("%q must never reach a removal", bad)
		}
	}
	if _, err := WindowsAddRuleScript("acme.internal", "not-an-ip"); err == nil {
		t.Fatal("a bad address must be refused")
	}
	rm, err := WindowsRemoveRuleScript("acme.internal")
	if err != nil || !strings.Contains(rm, "$_.Comment -eq '"+Marker+"'") {
		t.Fatalf("a removal filters on our marker: %q %v", rm, err)
	}
}

func TestSplitWindowsGather(t *testing.T) {
	n, s, err := SplitWindowsGather("[]\r\n" + windowsGatherSep + "\r\n\"a\"")
	if err != nil || n != "[]" || s != `"a"` {
		t.Fatalf("got %q %q %v", n, s, err)
	}
	if _, _, err := SplitWindowsGather("garbage"); err == nil {
		t.Fatal("output without the separator is unreadable")
	}
}
