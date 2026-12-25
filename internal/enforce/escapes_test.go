// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

import (
	"strings"
	"testing"
)

// The escape suite names five channels; each must be a row, so the
// run states it, and no row may claim more than the build does.
func TestDarwinEscapesCoverTheEscapeSuite(t *testing.T) {
	names := map[string]Escape{}
	for _, e := range DarwinEscapes {
		if e.Name == "" || e.Channel == "" || e.How == "" {
			t.Errorf("row %+v is missing a field", e)
		}
		if _, dup := names[e.Name]; dup {
			t.Errorf("row %q appears twice", e.Name)
		}
		names[e.Name] = e
		switch e.Handling {
		case EscapeCarried, EscapeRefused, EscapeUnverified, EscapeGap:
		default:
			t.Errorf("row %q has handling %q", e.Name, e.Handling)
		}
		if strings.ContainsRune(e.How+e.Channel+e.Name, '\u2014') {
			t.Errorf("row %q carries an em-dash", e.Name)
		}
	}
	// No row may claim carried before a real Mac has shown it.
	for _, e := range DarwinEscapes {
		if e.Handling == EscapeCarried {
			t.Errorf("%q claims carried; nothing the extension does is measured on this build", e.Name)
		}
	}
	for _, want := range []string{"open", "AppleScript", "launchctl submit", "sync folder", "clipboard"} {
		if _, ok := names[want]; !ok {
			t.Errorf("the escape suite's %q has no row", want)
		}
	}
	// What this build closes, and nothing more. The pf anchor's ICMP refusal is the CLI's own and is
	// tested here; everything the network extension decides stays unverified until the real-Mac read,
	// because the transparent proxy in this build has never carried a registered session.
	for name, want := range map[string]EscapeHandling{
		"direct TCP": EscapeUnverified, "DNS": EscapeUnverified, "other UDP": EscapeUnverified, "ICMP": EscapeRefused,
		"CLI killed": EscapeUnverified, "AppleScript": EscapeGap, "launchctl submit": EscapeGap,
	} {
		if got := names[name].Handling; got != want {
			t.Errorf("%q is %q, want %q", name, got, want)
		}
	}
}

func TestDarwinEscapeNoteNamesEveryOpenRowAndNoClosedOne(t *testing.T) {
	for _, icmp := range []PFReach{PFReached, PFHookMissing, PFAnchorAhead} {
		note := DarwinEscapeNote(icmp)
		if strings.Contains(note, "\n") {
			t.Fatalf("the note is one line: %q", note)
		}
		for _, e := range DarwinEscapesFor(icmp) {
			open := e.Handling == EscapeGap || e.Handling == EscapeUnverified
			if open && !strings.Contains(note, e.Name) {
				t.Errorf("icmp=%v: the note omits %q: %q", icmp, e.Name, note)
			}
			if !open && strings.Contains(note, e.Name+",") {
				t.Errorf("icmp=%v: the note lists the closed row %q: %q", icmp, e.Name, note)
			}
		}
	}
}

// A run whose block is not in force never claims ICMP refused: the row turns into a gap the start
// note names, and nothing else in the table moves.
func TestTheICMPRowIsAGapWhenTheBlockIsNotInForce(t *testing.T) {
	on, off := DarwinEscapesFor(PFReached), DarwinEscapesFor(PFAnchorAhead)
	if len(on) != len(DarwinEscapes) || len(off) != len(DarwinEscapes) {
		t.Fatalf("the table changed length: %d %d %d", len(DarwinEscapes), len(on), len(off))
	}
	for i := range off {
		if off[i].Name == "ICMP" {
			if off[i].Handling != EscapeGap || on[i].Handling != EscapeRefused {
				t.Errorf("ICMP is %q with the block and %q without, want refused and gap", on[i].Handling, off[i].Handling)
			}
			if strings.ContainsRune(off[i].How, '\u2014') || !strings.Contains(off[i].How, "this host's own address") {
				t.Errorf("the gap row does not say where ping leaves: %q", off[i].How)
			}
			continue
		}
		if off[i] != on[i] || on[i] != DarwinEscapes[i] {
			t.Errorf("row %q moved", off[i].Name)
		}
	}
	if !strings.Contains(DarwinEscapeNote(PFAnchorAhead), "ICMP") || strings.Contains(DarwinEscapeNote(PFReached), "ICMP") {
		t.Errorf("the note names ICMP only when it is open: %q / %q", DarwinEscapeNote(PFReached), DarwinEscapeNote(PFAnchorAhead))
	}
	// The gap row says what pf showed, and gives the /etc/pf.conf remedy only for a missing hook.
	for _, r := range []PFReach{PFHookMissing, PFHookQualified, PFPassQuickAhead, PFAnchorAhead, PFRulesUnreadable,
		PFTranslationPass, PFSiblingPassQuick, PFAnchorsUnreadable} {
		for _, e := range DarwinEscapesFor(r) {
			if e.Name != "ICMP" {
				continue
			}
			if !strings.Contains(e.How, r.String()) || (r == PFHookMissing) != strings.Contains(e.How, "/etc/pf.conf") {
				t.Errorf("%v: the ICMP row reads %q", r, e.How)
			}
		}
	}
	if DarwinEscapes[3].Handling != EscapeRefused {
		t.Error("DarwinEscapesFor(PFAnchorAhead) changed the shared table")
	}
}
