// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

import "strings"

// pfplan.go is the macOS ICMP refusal written down as data. A transparent
// proxy never sees an unprivileged SOCK_DGRAM echo, so for the run the CLI loads one named pf
// anchor that blocks ICMP echo REQUESTS, v4 type 8 and v6 type 128, and nothing else: replies,
// unreachables, neighbour discovery and path-MTU messages keep flowing, so the host's own
// networking is unchanged except that it cannot ping while an enforced run is up.

// PFAnchor is the prefix of each run's own anchor, PFAnchor-<pid>-<start> (AnchorFor): one run's
// start or end never touches another's rules, and a dead run's anchor is swept (pfstate.go).
const PFAnchor = "whisper-enforce"

// pfAnchorParent is the anchor macOS's main ruleset reaches, under which each run loads its own.
const pfAnchorParent = "com.apple"

// PFRules is the anchor's whole rule set, in pfctl's syntax, one rule per line.
func PFRules() string {
	return strings.Join([]string{
		"block drop out quick inet proto icmp all icmp-type echoreq",
		"block drop out quick inet6 proto icmp6 all icmp6-type echoreq",
		"",
	}, "\n")
}

// ParsePFToken reads the reference token `pfctl -E` prints ("Token : 1234..."). The run
// releases exactly that reference with `pfctl -X`, so pf is never turned off under another
// user of it, and is never left on by us.
func ParsePFToken(out string) (string, bool) {
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok || strings.TrimSpace(k) != "Token" {
			continue
		}
		v = strings.TrimSpace(v)
		if v == "" {
			return "", false
		}
		for _, c := range v {
			if c < '0' || c > '9' {
				return "", false
			}
		}
		return v, true
	}
	return "", false
}

// rulesHoldICMPBlock reads `pfctl -a <anchor> -s rules` and reports whether both echo-request
// blocks are there, v4 and v6.
func rulesHoldICMPBlock(out string) bool {
	return strings.Contains(out, "icmp-type echoreq") && strings.Contains(out, "icmp6-type echoreq")
}

// PFReach is what MainRulesReach observed in pf's main ruleset: PFReached, or the one thing that
// keeps the run's anchor from meeting every echo request. Its String is that observation in words,
// which is what the run prints, so a Mac that is not reached is told why and not left to guess;
// Advice adds the remedy where there is a known one.
type PFReach int

const (
	// PFReached: `anchor "com.apple/*" all` is there and nothing ahead of it can decide a packet.
	PFReached PFReach = iota
	// PFHookMissing: no `anchor "com.apple/*"` filter rule at all.
	PFHookMissing
	// PFHookQualified: the hook is there but narrowed to a direction, interface or protocol.
	PFHookQualified
	// PFPassQuickAhead: a `pass ... quick` rule comes first and decides packets before the hook.
	PFPassQuickAhead
	// PFAnchorAhead: another filter anchor comes first; a quick rule inside it ends evaluation.
	PFAnchorAhead
	// PFRulesUnreadable: `pfctl -s rules` failed, so reach is unknown and read as not reached.
	PFRulesUnreadable
)

func (r PFReach) String() string {
	hook := `anchor "` + pfAnchorParent + `/*"`
	switch r {
	case PFReached:
		return "pf's main ruleset reaches the com.apple/* anchors"
	case PFHookMissing:
		return "pf's main ruleset on this Mac has no " + hook + " rule"
	case PFHookQualified:
		return "pf's main ruleset narrows its " + hook + " rule to a direction, interface or protocol, so it does not reach the run's anchor for every echo"
	case PFPassQuickAhead:
		return "a pass quick rule comes ahead of " + hook + " in pf's main ruleset and decides packets before the run's anchor"
	case PFAnchorAhead:
		return "another anchor comes ahead of " + hook + " in pf's main ruleset, and a quick rule inside it (a VPN kill switch, say) can pass an echo before the run's anchor"
	case PFRulesUnreadable:
		return "pf's main ruleset could not be read, so whether it reaches the run's anchor is unknown"
	}
	return "pf's main ruleset does not reach the run's anchor"
}

// Advice is what restores the refusal, given only where the remedy is known and safe to state: a
// missing hook, which stock macOS ships in /etc/pf.conf. Every other cause is another tool's rule,
// which the run names and does not presume to fix, so its advice is empty.
func (r PFReach) Advice() string {
	if r == PFHookMissing {
		return `adding anchor "` + pfAnchorParent + `/*" to /etc/pf.conf (macOS ships it there) restores the refusal`
	}
	return ""
}

// MainRulesReach reads pf's main filter ruleset (`pfctl -s rules`) and reports whether it evaluates
// every anchor under parent for every packet, and when it does not, why (PFReach). Reached means an
// `anchor "<parent>/*"` rule with no direction, interface or protocol of its own (pfctl prints it as
// `anchor "<parent>/*" all`), with nothing ahead of it that can decide a packet first: no `pass ...
// quick` rule, and no other filter `anchor`, since a quick match inside any anchor ends evaluation
// just the same and what another tool loads there is not ours to read or to trust. Anything else is
// read as not reached, so the run never claims a refusal pf may not make. A `block` ahead of the hook
// only refuses more, so it does not count against it, and neither does a `scrub-anchor` (scrub
// normalises, it never passes) or a `nat-anchor`, `rdr-anchor` or `binat-anchor` should one appear:
// those are translation hooks, not filter rules. What this does not read is the translation ruleset
// itself (`pfctl -s nat`), where a `nat pass` rule would let a packet skip the filter; stock macOS
// has none, and its scope is named here rather than implied.
func MainRulesReach(out, parent string) (bool, PFReach) {
	hook := `"` + parent + `/*"`
	why := PFHookMissing
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "anchor":
			if len(f) >= 2 && f[1] == hook {
				if len(f) == 2 || (len(f) == 3 && f[2] == "all") {
					return true, PFReached
				}
				why = PFHookQualified
				continue
			}
			return false, PFAnchorAhead
		case "pass":
			for _, w := range f[1:] {
				if w == "quick" {
					return false, PFPassQuickAhead
				}
			}
		}
	}
	return false, why
}
