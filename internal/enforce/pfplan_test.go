// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

import (
	"strings"
	"testing"
)

func TestPFRulesBlockEchoRequestsAndNothingElse(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(PFRules()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want exactly two rules, got %d: %q", len(lines), lines)
	}
	want := map[string]bool{"inet proto icmp all icmp-type echoreq": false, "inet6 proto icmp6 all icmp6-type echoreq": false}
	for _, l := range lines {
		if !strings.HasPrefix(l, "block drop out quick ") {
			t.Fatalf("every rule is an outbound quick block: %q", l)
		}
		rest := strings.TrimPrefix(l, "block drop out quick ")
		if _, ok := want[rest]; !ok {
			t.Fatalf("unexpected rule %q: only echo requests may be blocked", l)
		}
		want[rest] = true
		for _, bad := range []string{"tcp", "udp", "echorep", "unreach", "pass"} {
			if strings.Contains(l, bad) {
				t.Fatalf("rule %q reaches beyond echo requests (%s)", l, bad)
			}
		}
	}
	for r, seen := range want {
		if !seen {
			t.Fatalf("missing rule %q", r)
		}
	}
	if PFAnchor != "whisper-enforce" {
		t.Fatalf("the anchor name is the one documented: %q", PFAnchor)
	}
}

func TestParsePFTokenTakesOnlyANumericToken(t *testing.T) {
	out := "No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 17946270327301234\n"
	if tok, ok := ParsePFToken(out); !ok || tok != "17946270327301234" {
		t.Fatalf("got %q %v", tok, ok)
	}
	for _, bad := range []string{"", "pf enabled\n", "Token : \n", "Token : 12;rm -rf /\n"} {
		if tok, ok := ParsePFToken(bad); ok {
			t.Fatalf("%q: took %q", bad, tok)
		}
	}
}
