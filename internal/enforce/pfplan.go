// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

import (
	"fmt"
	"path"
	"strings"
)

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
	// PFTranslationPass: a `nat pass`, `binat pass` or `rdr pass` rule can match an echo. A packet
	// that a translation rule passes never meets a filter rule, the run's block included.
	PFTranslationPass
	// PFSiblingPassQuick: an anchor under com.apple that pf evaluates before the run's holds a
	// `pass ... quick` rule that can match an echo.
	PFSiblingPassQuick
	// PFAnchorsUnreadable: the translation rules or a sibling anchor could not be read, so whether
	// an echo gets to the run's anchor is unknown and read as not reached.
	PFAnchorsUnreadable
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
	case PFTranslationPass:
		return "a translation rule with pass (nat pass, binat pass or rdr pass) in pf can let an echo out without any filter rule, so the run's anchor would not see it"
	case PFSiblingPassQuick:
		return "an anchor beside the run's, one pf evaluates first under " + hook + ", holds a pass quick rule that can let an echo out before the run's anchor"
	case PFAnchorsUnreadable:
		return "pf's translation rules or the anchors beside the run's could not be read, so whether an echo gets to the run's anchor is unknown"
	}
	return "pf's main ruleset does not reach the run's anchor"
}

// Advice is what restores the refusal, given only where the remedy is known and safe to state: a
// missing hook, which stock macOS ships in /etc/pf.conf. Every other cause is another tool's rule,
// which the run names and does not presume to fix, so its advice is empty. The advice says where the
// line goes, because after another tool's `pass quick` or anchor it would restore nothing.
func (r PFReach) Advice() string {
	if r == PFHookMissing {
		return `adding anchor "` + pfAnchorParent + `/*" to /etc/pf.conf (macOS ships it there), ahead of any pass quick rule and any other anchor, restores the refusal`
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
// those are translation hooks, not filter rules.
//
// The cause named is the first thing ahead of the hook, and it is named only when there is a hook for
// it to be ahead of: the whole ruleset is read, and one with no hook at all is PFHookMissing whatever
// else it holds. The main filter ruleset is all this reads; echoPassedFirst reads the translation
// rules and the anchors beside the run's.
func MainRulesReach(out, parent string) (bool, PFReach) {
	hook := `"` + parent + `/*"`
	why := PFHookMissing
	ahead := PFReached // the first blocker met so far, PFReached while there is none
	block := func(r PFReach) {
		if ahead == PFReached {
			ahead = r
		}
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "anchor":
			if len(f) >= 2 && f[1] == hook {
				if len(f) == 2 || (len(f) == 3 && f[2] == "all") {
					return ahead == PFReached, ahead
				}
				if why == PFHookMissing {
					if why = PFHookQualified; ahead != PFReached {
						why = ahead
					}
				}
				continue
			}
			block(PFAnchorAhead)
		case "pass":
			for _, w := range f[1:] {
				if w == "quick" {
					block(PFPassQuickAhead)
				}
			}
		}
	}
	return false, why
}

// anchorReader is the part of pf echoPassedFirst reads. An anchor is named by its full path, and ""
// is the main ruleset.
type anchorReader interface {
	// AnchorRules is the anchor's own filter rules, or with nat its translation rules, as
	// `pfctl -s rules` and `pfctl -s nat` print them.
	AnchorRules(anchor string, nat bool) (string, error)
	// AnchorsUnder lists the anchors directly under parent, by bare name.
	AnchorsUnder(parent string) ([]string, error)
}

// echoPassedFirst reports what in pf, outside the main filter ruleset, can let an echo request out
// before the run's anchor own (a bare name under parent) sees it. PFReached means nothing was found:
//
//   - every translation rule the main ruleset reaches, its nat, binat and rdr anchors followed: one
//     with `pass` ends the matter before the filter is asked (PFTranslationPass);
//   - every anchor beside own that pf evaluates earlier. pf walks the children of `parent/*` in name
//     order, so those are the names that sort before own, and a `pass ... quick` in one of them, or in
//     an anchor it calls, decides first (PFSiblingPassQuick). Other runs' anchors are ours and only
//     ever block.
//
// A rule counts when it could match an echo request leaving this Mac, whatever its addresses. One
// that is only for another protocol or another ICMP type, only for packets coming in, or only on lo0,
// where nothing leaves, does not. A blocking rule ahead of the pass is not taken into account, which
// errs toward not claiming. Anything that cannot be read is PFAnchorsUnreadable with the read error.
func echoPassedFirst(pf anchorReader, parent, own string) (PFReach, error) {
	nat := pfWalk{pf: pf, nat: true, seen: map[string]bool{}}
	if hit, err := nat.ruleset(""); err != nil {
		return PFAnchorsUnreadable, err
	} else if hit {
		return PFTranslationPass, nil
	}
	filter := pfWalk{pf: pf, seen: map[string]bool{}, before: parent + "/" + own}
	if hit, err := filter.children(parent); err != nil {
		return PFAnchorsUnreadable, err
	} else if hit {
		return PFSiblingPassQuick, nil
	}
	return PFReached, nil
}

// pfctlComplaint is the first line pfctl wrote to stderr in its own name, or "" when there is none.
func pfctlComplaint(stderr string) string {
	for _, l := range strings.Split(stderr, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "pfctl:") {
			return l
		}
	}
	return ""
}

// pfWalk follows one kind of rule, filter or translation, through the anchors that hold it.
type pfWalk struct {
	pf     anchorReader
	nat    bool
	before string          // when set, siblings of this path that do not sort before it are not read
	seen   map[string]bool // each anchor is read once
}

// ruleset reports whether the rules of the anchor at p, or of one it calls, can pass an echo.
func (w pfWalk) ruleset(p string) (bool, error) {
	if w.seen[p] {
		return false, nil
	}
	w.seen[p] = true
	out, err := w.pf.AnchorRules(p, w.nat)
	if err != nil {
		return false, err
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || !echoCanMatch(f) {
			continue
		}
		switch f[0] {
		case "anchor", "nat-anchor", "rdr-anchor", "binat-anchor":
			if (f[0] == "anchor") == w.nat {
				continue
			}
			hit, err := w.call(p, f)
			if hit || err != nil {
				return hit, err
			}
		case "nat", "rdr", "binat":
			if w.nat && len(f) > 1 && f[1] == "pass" {
				return true, nil
			}
		case "pass":
			for _, x := range f[1:] {
				if x == "quick" && !w.nat {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// call follows the anchor rule f, found in the anchor at p. pf reads a name from the anchor the rule
// is in, or from the top when it starts with a slash, and a last element of * as every child.
func (w pfWalk) call(p string, f []string) (bool, error) {
	if len(f) < 2 || len(f[1]) < 3 || f[1][0] != '"' || f[1][len(f[1])-1] != '"' {
		return false, fmt.Errorf("enforce: a pf anchor rule names no anchor: %q", strings.Join(f, " "))
	}
	name := f[1][1 : len(f[1])-1]
	if name[0] != '/' {
		name = "/" + p + "/" + name
	}
	name = strings.TrimPrefix(path.Clean(name), "/")
	if name == "*" {
		return w.children("")
	}
	if parent, ok := strings.CutSuffix(name, "/*"); ok {
		return w.children(parent)
	}
	return w.ruleset(name)
}

// children is ruleset over every anchor directly under parent.
func (w pfWalk) children(parent string) (bool, error) {
	names, err := w.pf.AnchorsUnder(parent)
	if err != nil {
		return false, err
	}
	for _, n := range names {
		p := n
		if parent != "" {
			p = parent + "/" + n
		}
		if _, _, ours := anchorKey(n); ours && parent == pfAnchorParent {
			continue
		}
		if w.before != "" && path.Dir(w.before) == parent && p >= w.before {
			continue
		}
		hit, err := w.ruleset(p)
		if err != nil && !w.listed(parent, n) {
			continue // it was removed between the listing and the read, so it passes nothing
		}
		if hit || err != nil {
			return hit, err
		}
	}
	return false, nil
}

// listed reports whether name is still under parent. A listing that fails says yes, so the read
// error that led here stands.
func (w pfWalk) listed(parent, name string) bool {
	names, err := w.pf.AnchorsUnder(parent)
	if err != nil {
		return true
	}
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}

// echoCanMatch reports whether a pf rule, split into fields as pfctl prints it, could match an echo
// request going out on an interface other than lo0. It says no only on a word it knows, so a form it
// does not know counts as a match.
func echoCanMatch(f []string) bool {
	for i, w := range f {
		next := ""
		if i+1 < len(f) {
			next = f[i+1]
		}
		switch w {
		case "label", "tag", "tagged":
			return true // free text follows, and every word that narrows the match comes before it
		case "in":
			if i == 1 || (i == 2 && f[0] == "anchor") {
				return false
			}
		case "on":
			if next == "lo0" {
				return false
			}
		case "proto":
			switch strings.ToLower(next) {
			case "icmp", "icmp6", "ipv6-icmp", "1", "58", "{", "":
			default:
				return false
			}
		case "icmp-type", "icmp6-type":
			switch next {
			case "echoreq", "8", "128", "{", "":
			default:
				return false
			}
		}
	}
	return true
}
