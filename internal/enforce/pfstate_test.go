// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

import (
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// fakePF is pf as the runs see it: anchors with rules, and the reference tokens held.
type fakePF struct {
	anchors   map[string]string
	tokens    map[string]bool
	next      int
	enableErr error
	loadErr   error
	dropLoad  bool           // Load reports success but nothing reads back
	onAnchors func()         // runs inside Anchors, before the listing is taken
	released  map[string]int // how many times each token was given back
	main      string         // pf's main ruleset, as `pfctl -s rules` prints it
	mainErr   error
}

func newFakePF() *fakePF {
	return &fakePF{anchors: map[string]string{}, tokens: map[string]bool{}, released: map[string]int{},
		main: macOSMainRules}
}

// macOSMainRules is `pfctl -s rules` on a stock macOS /etc/pf.conf.
const macOSMainRules = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"

func (f *fakePF) MainRules() (string, error) { return f.main, f.mainErr }

func (f *fakePF) Enable() (string, error) {
	if f.enableErr != nil {
		return "", f.enableErr
	}
	f.next++
	t := strconv.Itoa(1000 + f.next)
	f.tokens[t] = true
	return t, nil
}
func (f *fakePF) Release(t string) { f.released[t]++; delete(f.tokens, t) }
func (f *fakePF) Load(a, r string) error {
	if f.loadErr != nil {
		return f.loadErr
	}
	f.anchors[a] = r
	return nil
}
func (f *fakePF) Flush(a string) { delete(f.anchors, a) }
func (f *fakePF) Loaded(a string) bool {
	if f.dropLoad {
		return false
	}
	return rulesHoldICMPBlock(f.anchors[a])
}
func (f *fakePF) Anchors() ([]string, error) {
	if hook := f.onAnchors; hook != nil {
		f.onAnchors = nil
		hook()
	}
	var out []string
	for a := range f.anchors {
		out = append(out, a)
	}
	sort.Strings(out)
	return out, nil
}

// procs stands in for the process table: pid -> start time of the process that holds it now.
type procs map[int]int64

func (p procs) alive(pid int, start int64) bool { s, ok := p[pid]; return ok && s == start }

func newState(t *testing.T, pf *fakePF, p procs) pfState {
	return pfState{dir: t.TempDir(), ops: pf, alive: p.alive}
}

func blocks(pf *fakePF, pid int, start int64) bool {
	return pf.anchors[AnchorFor(pid, start)] == PFRules()
}

// Run B starting and ending while run A is up leaves A's ICMP block, and A's pf reference, exactly
// as they were.
func TestASecondRunStartingAndEndingLeavesTheFirstEnforced(t *testing.T) {
	pf, p := newFakePF(), procs{100: 1, 200: 2}
	s := newState(t, pf, p)
	relA, err := s.load(100, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !blocks(pf, 100, 1) {
		t.Fatal("run A's anchor holds no rules")
	}
	relB, err := s.load(200, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !blocks(pf, 100, 1) {
		t.Fatal("run B's start emptied run A's anchor")
	}
	if len(pf.tokens) != 2 {
		t.Fatalf("each run holds its own pf reference, got %v", pf.tokens)
	}
	relB()
	relB()
	if !blocks(pf, 100, 1) {
		t.Fatal("run B's end emptied run A's anchor: A now runs unenforced")
	}
	if blocks(pf, 200, 2) || len(pf.tokens) != 1 {
		t.Fatalf("run B left its own part behind: anchors %v tokens %v", pf.anchors, pf.tokens)
	}
	relA()
	if len(pf.anchors) != 0 || len(pf.tokens) != 0 {
		t.Fatalf("the last run left pf state: anchors %v tokens %v", pf.anchors, pf.tokens)
	}
	if ents, _ := os.ReadDir(s.dir); len(ents) != 0 {
		t.Fatalf("records left behind: %v", ents)
	}
}

// Run B starting while run A's start is sweeping: B writes its record and loads its anchor in the
// gap between A's two reads of the state. A must not take B's anchor for an orphan and flush it.
// The sweep lists pf's anchors before it reads the records, and re-reads a record before it flushes
// what looks like an orphan, so B is seen either way.
func TestARunStartingMidSweepKeepsItsAnchor(t *testing.T) {
	pf, p := newFakePF(), procs{100: 1, 200: 2}
	s := newState(t, pf, p)
	var relB func()
	var errB error
	// The hook runs inside the first Anchors listing, which is A's sweep; B's own sweep inside
	// it finds the hook already spent.
	pf.onAnchors = func() { relB, errB = s.load(200, 2) }
	relA, err := s.load(100, 1)
	if err != nil {
		t.Fatal(err)
	}
	if errB != nil {
		t.Fatal(errB)
	}
	if !blocks(pf, 200, 2) {
		t.Fatal("run A's sweep flushed run B's live anchor: B now runs unenforced")
	}
	if !blocks(pf, 100, 1) || len(pf.tokens) != 2 {
		t.Fatalf("both runs should hold their part: anchors %v tokens %v", pf.anchors, pf.tokens)
	}
	relB()
	relA()
	if len(pf.anchors) != 0 || len(pf.tokens) != 0 {
		t.Fatalf("pf state left behind: anchors %v tokens %v", pf.anchors, pf.tokens)
	}
}

// pfctl reporting success is not enough: an anchor that does not read back is undone, and the run
// does not claim the block.
func TestAnAnchorThatDoesNotReadBackIsNotClaimed(t *testing.T) {
	pf, p := newFakePF(), procs{100: 1}
	pf.dropLoad = true
	s := newState(t, pf, p)
	if _, err := s.load(100, 1); err == nil {
		t.Fatal("a block that never read back was reported loaded")
	}
	if len(pf.anchors) != 0 || len(pf.tokens) != 0 {
		t.Fatalf("the failed load left pf state: anchors %v tokens %v", pf.anchors, pf.tokens)
	}
	if ents, _ := os.ReadDir(s.dir); len(ents) != 0 {
		t.Fatalf("the failed load left a record: %v", ents)
	}
}

// A run that died without its teardown (SIGKILL, a fatal error) is cleaned up by the next run's
// start: its anchor flushed, its pf reference released, its record removed.
func TestTheNextRunSweepsUpBehindADeadOne(t *testing.T) {
	pf, p := newFakePF(), procs{100: 1, 200: 2}
	s := newState(t, pf, p)
	if _, err := s.load(100, 1); err != nil {
		t.Fatal(err)
	}
	delete(p, 100) // killed: no teardown ran
	rel, err := s.load(200, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pf.anchors[AnchorFor(100, 1)]; ok {
		t.Fatal("the dead run's anchor is still loaded")
	}
	if len(pf.tokens) != 1 {
		t.Fatalf("the dead run's pf reference is still held: %v", pf.tokens)
	}
	if _, err := os.Stat(s.recordPath(100, 1)); !os.IsNotExist(err) {
		t.Fatal("the dead run's record is still there")
	}
	rel()
}

// A pid now held by another process (a different start time) is a dead holder too.
func TestAReusedPidIsNotTheRunThatWroteTheRecord(t *testing.T) {
	pf, p := newFakePF(), procs{100: 1}
	s := newState(t, pf, p)
	if _, err := s.load(100, 1); err != nil {
		t.Fatal(err)
	}
	p[100] = 99
	if n := s.sweep(false); n != 1 || blocks(pf, 100, 1) || len(pf.tokens) != 0 {
		t.Fatalf("swept %d; anchors %v tokens %v", n, pf.anchors, pf.tokens)
	}
}

// The anchor sweep flushes an anchor of ours with no live record behind it (a run that died between
// loading and anything else), never a live run's, and never an anchor that is not ours.
func TestTheAnchorSweepTouchesOnlyDeadRunsAnchors(t *testing.T) {
	pf, p := newFakePF(), procs{100: 1}
	s := newState(t, pf, p)
	rel, err := s.load(100, 1)
	if err != nil {
		t.Fatal(err)
	}
	pf.anchors[AnchorFor(300, 3)] = PFRules()
	pf.anchors["whisper-enforce-x"] = "other"
	pf.anchors["somebody-else"] = "other"
	if n := s.sweep(true); n != 1 {
		t.Fatalf("swept %d, want 1", n)
	}
	if !blocks(pf, 100, 1) || pf.anchors["whisper-enforce-x"] == "" || pf.anchors["somebody-else"] == "" {
		t.Fatalf("the sweep touched what it must not: %v", pf.anchors)
	}
	if _, ok := pf.anchors[AnchorFor(300, 3)]; ok {
		t.Fatal("the orphan anchor survived")
	}
	// The record-only sweep (what `whisper` runs at start as root) never lists anchors.
	pf.anchors[AnchorFor(301, 4)] = PFRules()
	if n := s.sweep(false); n != 0 || pf.anchors[AnchorFor(301, 4)] == "" {
		t.Fatalf("the record-only sweep listed anchors (swept %d)", n)
	}
	rel()
}

// A failure on the way up leaves nothing behind.
func TestAFailedLoadUndoesItsPart(t *testing.T) {
	for name, set := range map[string]func(*fakePF){
		"enable": func(f *fakePF) { f.enableErr = errors.New("no pf") },
		"load":   func(f *fakePF) { f.loadErr = errors.New("syntax") },
	} {
		pf := newFakePF()
		set(pf)
		s := newState(t, pf, procs{100: 1})
		if _, err := s.load(100, 1); err == nil {
			t.Fatalf("%s: no error", name)
		}
		if len(pf.anchors) != 0 || len(pf.tokens) != 0 {
			t.Fatalf("%s: left anchors %v tokens %v", name, pf.anchors, pf.tokens)
		}
		if ents, _ := os.ReadDir(s.dir); len(ents) != 0 {
			t.Fatalf("%s: left records %v", name, ents)
		}
	}
}

// A record that is not what its name says is never trusted to undo anything, under either naming.
func TestAForgedRecordIsDroppedNotObeyed(t *testing.T) {
	for _, start := range []int64{legacyStart, 1, 2} {
		pf, p := newFakePF(), procs{}
		s := newState(t, pf, p)
		pf.tokens["777"] = true
		pf.anchors["com.apple"] = "system"
		pf.anchors[AnchorFor(100, 5)] = "another run's"
		for _, body := range []string{
			`{"pid":100,"start":1,"anchor":"com.apple","token":"777"}`,
			`{"pid":100,"start":5,"anchor":"whisper-enforce-100-5","token":"777"}`,
		} {
			if err := os.WriteFile(s.recordPath(100, start), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			s.sweep(false)
			if !pf.tokens["777"] || pf.anchors["com.apple"] == "" || pf.anchors[AnchorFor(100, 5)] == "" {
				t.Fatalf("start %d: a forged record %s released a token or flushed an anchor it does not own", start, body)
			}
			if _, err := os.Stat(s.recordPath(100, start)); !os.IsNotExist(err) {
				t.Fatalf("start %d: the forged record %s was kept", start, body)
			}
		}
	}
}

func TestAnchorNamesAndParsing(t *testing.T) {
	if AnchorFor(42, 1734400000123456) != "whisper-enforce-42-1734400000123456" {
		t.Fatalf("got %q", AnchorFor(42, 1734400000123456))
	}
	if AnchorFor(42, legacyStart) != "whisper-enforce-42" {
		t.Fatalf("the earlier naming is %q", AnchorFor(42, legacyStart))
	}
	for name, want := range map[string]runID{
		"whisper-enforce-42-1734400000123456": {42, 1734400000123456},
		"whisper-enforce-42":                  {42, legacyStart},
	} {
		pid, start, ok := anchorKey(name)
		if !ok || (runID{pid, start}) != want {
			t.Errorf("%q read as %d %d %v, want %v", name, pid, start, ok, want)
		}
	}
	for _, bad := range []string{
		"whisper-enforce", "whisper-enforce-", "whisper-enforce-4x", "whisper-enforce-0", "other-42",
		"whisper-enforce-42-", "whisper-enforce-42-0", "whisper-enforce-42-007", "whisper-enforce-042-7",
		"whisper-enforce-42-+7", "whisper-enforce-42-7-8", "whisper-enforce--7", "whisper-enforce-42-1234567890123456789",
		"whisper-enforce-42- 7",
	} {
		if _, _, ok := anchorKey(bad); ok {
			t.Errorf("%q read as ours", bad)
		}
	}
	out := "  com.apple/250.ApplicationFirewall\n  com.apple/whisper-enforce-42-7\n  com.apple/a/b\n  other/x\n"
	got := ParseAnchors(out, "com.apple")
	if len(got) != 2 || got[0] != "250.ApplicationFirewall" || got[1] != "whisper-enforce-42-7" {
		t.Fatalf("got %q", got)
	}
}

// held counts what pf holds for the runs: anchors carrying the ICMP block, records on disk, and
// pf references.
func held(t *testing.T, pf *fakePF, s pfState) (anchors, records, tokens int) {
	t.Helper()
	for _, r := range pf.anchors {
		if r == PFRules() {
			anchors++
		}
	}
	ents, _ := os.ReadDir(s.dir)
	return anchors, len(ents), len(pf.tokens)
}

// A pid reused while a sweep holds a stale record. Run D (pid 300) died and left its record and
// anchor. Run A's sweep reads D's record; before it acts on it, pid 300 is reused by run B, which
// sweeps D up itself, writes its own record and loads its own anchor. A then judges D dead (the
// start time no longer matches) and must touch nothing of B's: not its anchor, not its record, not
// its pf reference, and must not release D's reference a second time.
func TestAReusedPidDoesNotLoseItsAnchorToAStaleSweep(t *testing.T) {
	pf, p := newFakePF(), procs{100: 1, 300: 3}
	s := newState(t, pf, p)
	if _, err := s.load(300, 3); err != nil {
		t.Fatal(err)
	}
	delete(p, 300) // D is killed: no teardown ran
	var relB func()
	var errB error
	hook := func() {
		p[300] = 30 // the pid is reused
		relB, errB = s.load(300, 30)
	}
	s.alive = func(pid int, start int64) bool {
		if h := hook; h != nil && pid == 300 && start == 3 {
			hook = nil // only A's first judgement of D runs B; B's own sweep finds it spent
			h()
		}
		return p.alive(pid, start)
	}
	relA, err := s.load(100, 1)
	if err != nil {
		t.Fatal(err)
	}
	if errB != nil {
		t.Fatal(errB)
	}
	if a, r, k := held(t, pf, s); a != 2 || r != 2 || k != 2 {
		t.Errorf("run A's stale sweep took run B's part: %d anchors, %d records, %d references held, want 2 each (anchors %v)",
			a, r, k, pf.anchors)
	}
	for tok, n := range pf.released {
		if n != 1 {
			t.Errorf("pf reference %s was given back %d times", tok, n)
		}
	}
	relB()
	relA()
	if a, r, k := held(t, pf, s); a != 0 || r != 0 || k != 0 {
		t.Fatalf("pf state left behind: %d anchors, %d records, %d references", a, r, k)
	}
}

// An anchor that loads and reads back is not a refusal when pf's main ruleset never reaches it.
// The run is told the block is not in force (ErrICMPNotReached), and nothing of it stays in pf:
// no anchor, no reference, no record.
func TestAnAnchorTheMainRulesetDoesNotReachIsNotClaimed(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(*fakePF)
		want PFReach
	}{
		"no hook":          {func(f *fakePF) { f.main = "scrub-anchor \"com.apple/*\" all fragment reassemble\n" }, PFHookMissing},
		"empty ruleset":    {func(f *fakePF) { f.main = "" }, PFHookMissing},
		"pass quick first": {func(f *fakePF) { f.main = "pass out quick all\n" + macOSMainRules }, PFPassQuickAhead},
		"vpn anchor first": {func(f *fakePF) { f.main = "anchor \"vpn\" all\n" + macOSMainRules }, PFAnchorAhead},
		"inbound only":     {func(f *fakePF) { f.main = "anchor \"com.apple/*\" in all\n" }, PFHookQualified},
		"unreadable":       {func(f *fakePF) { f.mainErr = errors.New("pfctl: /dev/pf: Permission denied") }, PFRulesUnreadable},
	} {
		pf := newFakePF()
		c.set(pf)
		s := newState(t, pf, procs{100: 1})
		_, err := s.load(100, 1)
		if !errors.Is(err, ErrICMPNotReached) {
			t.Errorf("%s: got %v, want ErrICMPNotReached", name, err)
		}
		if got := ICMPReachOf(err); got != c.want {
			t.Errorf("%s: cause %v, want %v", name, got, c.want)
		}
		if err != nil && (c.want == PFHookMissing) != strings.Contains(err.Error(), "/etc/pf.conf") {
			t.Errorf("%s: the /etc/pf.conf advice belongs to a missing hook only: %v", name, err)
		}
		if len(pf.anchors) != 0 || len(pf.tokens) != 0 {
			t.Errorf("%s: left anchors %v tokens %v", name, pf.anchors, pf.tokens)
		}
		if ents, _ := os.ReadDir(s.dir); len(ents) != 0 {
			t.Errorf("%s: left records %v", name, ents)
		}
	}
	// The stock ruleset, and one with a block ahead of the hook, are reached.
	for _, main := range []string{macOSMainRules, "block drop in quick proto tcp to port 23\n" + macOSMainRules} {
		pf := newFakePF()
		pf.main = main
		rel, err := newState(t, pf, procs{100: 1}).load(100, 1)
		if err != nil {
			t.Fatalf("%q: %v", main, err)
		}
		rel()
	}
}

func TestMainRulesReach(t *testing.T) {
	const vpn = "anchor \"vpn\" all\n"
	for out, want := range map[string]PFReach{
		macOSMainRules:                                PFReached,
		"anchor \"com.apple/*\"\n":                    PFReached,
		"  anchor \"com.apple/*\" all  \n":            PFReached,
		"pass in quick on lo0 all\n" + macOSMainRules: PFPassQuickAhead,
		"pass out all\n" + macOSMainRules:             PFReached,
		"block drop out quick all\n" + macOSMainRules: PFReached,
		"anchor \"com.apple/*\" out all\n":            PFHookQualified,
		"anchor \"com.apple/*\" on en0 all\n":         PFHookQualified,
		"anchor \"com.apple\" all\n":                  PFAnchorAhead,
		"anchor \"com.apple/x\" all\n":                PFAnchorAhead,
		"nat-anchor \"com.apple/*\" all\n":            PFHookMissing,
		"scrub-anchor \"com.apple/*\" all\n":          PFHookMissing,
		"":                                            PFHookMissing,
		// A foreign filter anchor ahead of the hook can end evaluation with a quick rule of its
		// own (a VPN kill switch passing out on utunN), so it is not reached; after the hook it is.
		vpn + macOSMainRules: PFAnchorAhead,
		"anchor \"vpn\" out on utun3 all\n" + macOSMainRules:                        PFAnchorAhead,
		"scrub-anchor \"com.apple/*\" all\n" + vpn + "anchor \"com.apple/*\" all\n": PFAnchorAhead,
		macOSMainRules + vpn:                    PFReached,
		macOSMainRules + "pass out quick all\n": PFReached,
		// Translation and scrub hooks are not filter rules and never pass a packet in the filter.
		"scrub-anchor \"vpn\" all fragment reassemble\n" + macOSMainRules: PFReached,
		"nat-anchor \"vpn\" all\n" + macOSMainRules:                       PFReached,
		"rdr-anchor \"vpn\" all\n" + macOSMainRules:                       PFReached,
		"binat-anchor \"vpn\" all\n" + macOSMainRules:                     PFReached,
		// A narrowed hook is the com.apple anchors themselves, not a foreign one: a full hook
		// after it still reaches, and with none the cause is the narrowing.
		"anchor \"com.apple/*\" in all\n" + macOSMainRules: PFReached,
		"anchor \"com.apple/*\" in all\n" + vpn:            PFAnchorAhead,
	} {
		ok, got := MainRulesReach(out, "com.apple")
		if got != want || ok != (want == PFReached) {
			t.Errorf("%q: got %v %v, want %v", out, ok, got, want)
		}
	}
}

// The words a run prints for each cause say what was observed, and only a missing hook carries the
// /etc/pf.conf remedy; nothing claims a refusal and nothing carries an em-dash.
func TestEachReachCauseSaysWhatPfShowed(t *testing.T) {
	for r, word := range map[PFReach]string{
		PFHookMissing:     "has no",
		PFHookQualified:   "narrows",
		PFPassQuickAhead:  "pass quick",
		PFAnchorAhead:     "another anchor",
		PFRulesUnreadable: "could not be read",
	} {
		s := r.String()
		if !strings.Contains(s, word) || strings.ContainsRune(s, '\u2014') {
			t.Errorf("%d: %q does not say %q", r, s, word)
		}
		if (r == PFHookMissing) != strings.Contains(r.Advice(), "/etc/pf.conf") || strings.Contains(s, "/etc/pf.conf") {
			t.Errorf("%d: advice %q / observation %q", r, r.Advice(), s)
		}
	}
	if PFReached.Advice() != "" {
		t.Error("a reached ruleset has no advice")
	}
	if ICMPReachOf(nil) != PFReached || ICMPReachOf(errors.New("x")) != PFRulesUnreadable ||
		ICMPReachOf(&ICMPNotReachedError{Reach: PFReached}) != PFRulesUnreadable {
		t.Error("ICMPReachOf reads something other than a cause as reached")
	}
}

// Anchors and records from the earlier pid-only naming are still swept when their run is dead, and
// left alone while it lives.
func TestTheSweepCleansUpTheEarlierNaming(t *testing.T) {
	pf, p := newFakePF(), procs{100: 1, 400: 4}
	s := newState(t, pf, p)
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, r := range []pfRecord{
		{PID: 300, Start: 3, Anchor: AnchorFor(300, legacyStart), Token: "900"},
		{PID: 400, Start: 4, Anchor: AnchorFor(400, legacyStart), Token: "901"},
	} {
		b, _ := json.Marshal(r)
		if err := os.WriteFile(s.recordPath(r.PID, legacyStart), b, 0o600); err != nil {
			t.Fatal(err)
		}
		pf.anchors[r.Anchor] = PFRules()
		pf.tokens[r.Token] = true
	}
	pf.anchors[AnchorFor(500, legacyStart)] = PFRules() // died between its record's removal and its flush
	rel, err := s.load(100, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pf.anchors[AnchorFor(300, legacyStart)]; ok || pf.tokens["900"] {
		t.Fatalf("the dead earlier-named run was not swept: anchors %v tokens %v", pf.anchors, pf.tokens)
	}
	if _, ok := pf.anchors[AnchorFor(500, legacyStart)]; ok {
		t.Fatal("an earlier-named orphan anchor survived")
	}
	if !blocks(pf, 400, legacyStart) || !pf.tokens["901"] {
		t.Fatalf("the live earlier-named run lost its part: anchors %v tokens %v", pf.anchors, pf.tokens)
	}
	rel()
}
