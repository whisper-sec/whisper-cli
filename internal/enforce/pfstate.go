// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// pfstate.go is how enforced runs share pf without stepping on each other, and how a run that died
// without its teardown is cleaned up after. It is portable so both properties are tested on every
// platform against a fake pf; pf_darwin.go supplies the real one.
//
// Each run owns an anchor of its own, PFAnchor-<pid>-<start>, so a second run starting or ending
// never touches the first one's rules. Before it loads anything, a run writes a record, named the
// same way, holding its pid, the process start time, the anchor and (once pf gave it one) its
// reference token. A record whose process is gone (the pid is dead, or is now another process with
// a different start time) is a run that ended without its teardown: SIGKILL, a fatal runtime error,
// a panic off the main goroutine. The sweep flushes that run's anchor, releases its pf reference
// and removes the record. Because the record is written before the anchor is loaded, an anchor of
// ours with no live record left behind it is also a dead run's, and is flushed.
//
// The start time is in both names because a pid alone does not name a run. A sweep that read a dead
// run's record could otherwise act on it after the pid had been reused by a run that loaded an
// anchor and wrote a record under the same names, and flush that live run's block. Named by pid and
// start, everything a sweep can touch belongs to the dead run it judged, and removing the record is
// the claim: of two sweeps holding the same record, only the one whose remove succeeds releases the
// reference. Earlier versions named both by pid alone; the sweep still reads those
// (legacyStart), re-reading the record before it removes one.

// pfOps is the part of pfctl the state needs.
type pfOps interface {
	// Enable takes one pf reference and returns its token.
	Enable() (string, error)
	// Release gives the reference with token back.
	Release(token string)
	// Load replaces anchor's rules with rules.
	Load(anchor, rules string) error
	// Flush empties anchor.
	Flush(anchor string)
	// Anchors lists the anchors directly under the parent the runs load into, by bare name.
	Anchors() ([]string, error)
	// Loaded reports whether anchor holds the run's ICMP rules right now, read back from pf.
	Loaded(anchor string) bool
	// MainRules is pf's main filter ruleset as `pfctl -s rules` prints it.
	MainRules() (string, error)
	// anchorReader is what else can let an echo out before the run's anchor.
	anchorReader
}

// pfRecord is one run's record.
type pfRecord struct {
	PID    int    `json:"pid"`
	Start  int64  `json:"start"`
	Anchor string `json:"anchor"`
	Token  string `json:"token,omitempty"`
}

// pfState is the shared state: the record directory, pf, and how a holder is judged alive.
type pfState struct {
	dir   string
	ops   pfOps
	alive func(pid int, start int64) bool
}

// legacyStart marks a run key from the earlier naming, PFAnchor-<pid> and <pid>.json, which no
// build writes now. Its record carries the start time; its names do not.
const legacyStart = 0

// AnchorFor is the anchor the run with this pid and start time owns.
func AnchorFor(pid int, start int64) string {
	if start == legacyStart {
		return PFAnchor + "-" + strconv.Itoa(pid)
	}
	return PFAnchor + "-" + strconv.Itoa(pid) + "-" + strconv.FormatInt(start, 10)
}

// runKey reads the "<pid>-<start>" (or, from the earlier naming, "<pid>") that follows the prefix
// in an anchor or record name. Both numbers must be written the one way AnchorFor writes them;
// anything else is not ours.
func runKey(s string) (pid int, start int64, ok bool) {
	ps, ss, two := strings.Cut(s, "-")
	if pid = int(canonical(ps, 10)); pid == 0 {
		return 0, 0, false
	}
	if !two {
		return pid, legacyStart, true
	}
	if start = canonical(ss, 18); start == 0 {
		return 0, 0, false
	}
	return pid, start, true
}

// anchorKey is the run an anchor name of ours carries.
func anchorKey(name string) (pid int, start int64, ok bool) {
	rest, ok := strings.CutPrefix(name, PFAnchor+"-")
	if !ok {
		return 0, 0, false
	}
	return runKey(rest)
}

// canonical is s read as a positive number of at most max digits written the one way
// strconv writes one: decimal digits only, no sign, no leading zero. Anything else is 0, so
// "0042" or "+42" never stands for 42.
func canonical(s string, max int) int64 {
	if s == "" || len(s) > max || s[0] == '0' {
		return 0
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != s {
		return 0
	}
	return n
}

func (s pfState) recordPath(pid int, start int64) string {
	if start == legacyStart {
		return filepath.Join(s.dir, strconv.Itoa(pid)+".json")
	}
	return filepath.Join(s.dir, strconv.Itoa(pid)+"-"+strconv.FormatInt(start, 10)+".json")
}

// writeRecord writes r, replacing a record of the same run (only the run itself writes its names).
// Never through a link.
func (s pfState) writeRecord(r pfRecord) error {
	b, _ := json.Marshal(r)
	p := s.recordPath(r.PID, r.Start)
	tmp := p + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}

// recordFor reads the record of the run named (pid, start). A record that is unreadable, or is not
// what its name says, is removed and reported absent: nothing in it can be trusted to undo, and a
// live run always writes its record whole (a rename), so a broken one is never a live run's.
func (s pfState) recordFor(pid int, start int64) (pfRecord, bool) {
	p := s.recordPath(pid, start)
	b, err := os.ReadFile(p)
	if err != nil {
		return pfRecord{}, false
	}
	var r pfRecord
	if json.Unmarshal(b, &r) != nil || r.PID != pid || r.Anchor != AnchorFor(pid, start) ||
		(start != legacyStart && r.Start != start) {
		_ = os.Remove(p)
		return pfRecord{}, false
	}
	return r, true
}

// claim removes a dead run's record, and reports whether this sweep is the one that removed it and
// so owns the rest of the cleanup. A record named by pid and start can only be that run's, so the
// remove alone decides. One from the earlier naming is re-read first: its pid may have been reused
// by a run of that build since the sweep read it, and that run's record is left alone.
func (s pfState) claim(key runID, r pfRecord) bool {
	if key.start == legacyStart {
		if cur, ok := s.recordFor(key.pid, legacyStart); !ok || cur != r {
			return false
		}
	}
	return os.Remove(s.recordPath(key.pid, key.start)) == nil
}

// runID is the run a record's file name names: start is legacyStart for the earlier naming.
type runID struct {
	pid   int
	start int64
}

// keyed is a record with the run its file is named by.
type keyed struct {
	key runID
	rec pfRecord
}

func (s pfState) records() []keyed {
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return nil
	}
	var out []keyed
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		stem, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok {
			continue
		}
		pid, start, ok := runKey(stem)
		if !ok {
			continue
		}
		if r, ok := s.recordFor(pid, start); ok {
			out = append(out, keyed{runID{pid, start}, r})
		}
	}
	return out
}

// sweep cleans up after every run whose holder is gone. With anchors, it also lists pf's anchors and
// flushes ours that no live record stands behind. It returns how many runs it cleaned up after.
//
// The order is what keeps a run that starts meanwhile safe. pf's anchors are listed FIRST and the
// records read after: a run writes its record before it loads its anchor, so every anchor in the
// listing already had its record on disk when it was listed. Each orphan is then judged by reading
// its own record again, at the moment of the decision, never from a snapshot taken earlier; a run
// that wrote its record and loaded its anchor while this sweep was under way is seen alive and left
// alone. (Reading the records first and listing second flushed exactly that run's anchor.)
//
// The records the first loop reads are a snapshot too, and a dead run's pid can be reused before the
// sweep acts on one. That is safe because the names carry the start time: the reused pid's run has
// an anchor and a record of its own, which nothing here touches, and claim lets only one sweep
// release a dead run's reference.
func (s pfState) sweep(anchors bool) int {
	n := 0
	swept := map[string]bool{}
	var names []string
	if anchors {
		var err error
		if names, err = s.ops.Anchors(); err != nil {
			names = nil
		}
	}
	for _, k := range s.records() {
		r := k.rec
		if s.alive(r.PID, r.Start) || !s.claim(k.key, r) {
			continue
		}
		s.ops.Flush(r.Anchor)
		if r.Token != "" {
			s.ops.Release(r.Token)
		}
		swept[r.Anchor] = true
		n++
	}
	for _, a := range names {
		pid, start, ok := anchorKey(a)
		if !ok || swept[a] {
			continue
		}
		if r, ok := s.recordFor(pid, start); ok && s.alive(r.PID, r.Start) {
			continue
		}
		s.ops.Flush(a)
		n++
	}
	return n
}

// load is one run's ICMP block: the sweep, the record, a pf reference, the run's own anchor. The
// release it returns undoes exactly this run's part and nothing of another run's.
func (s pfState) load(pid int, start int64) (release func(), err error) {
	s.sweep(true)
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, fmt.Errorf("enforce: the run's pf record directory: %w", err)
	}
	if start == legacyStart {
		return nil, fmt.Errorf("enforce: the run has no start time to name its pf anchor by")
	}
	r := pfRecord{PID: pid, Start: start, Anchor: AnchorFor(pid, start)}
	if err := s.writeRecord(r); err != nil {
		return nil, fmt.Errorf("enforce: writing the run's pf record: %w", err)
	}
	undo := func() {
		s.ops.Flush(r.Anchor)
		if r.Token != "" {
			s.ops.Release(r.Token)
		}
		_ = os.Remove(s.recordPath(pid, start))
	}
	tok, err := s.ops.Enable()
	if err != nil {
		undo()
		return nil, err
	}
	r.Token = tok
	// A crash between Enable and this write leaves a record with no token: the sweep then flushes
	// the anchor (none is loaded yet) and removes the record, but cannot release a reference it was
	// never told about, so pf stays enabled with one reference nobody holds. The window is two
	// syscalls wide; closing it needs pf's own reference listing to name the holder, which it does
	// not (it names the pfctl process that asked, which exits at once).
	if err := s.writeRecord(r); err != nil {
		undo()
		return nil, fmt.Errorf("enforce: writing the run's pf record: %w", err)
	}
	if err := s.ops.Load(r.Anchor, PFRules()); err != nil {
		undo()
		return nil, err
	}
	// Claimed only once pf answers with the rules: a load that pfctl accepted but pf does not hold
	// (another manager flushing in between) is a refused start, never a block that is not there.
	if !s.ops.Loaded(r.Anchor) {
		undo()
		return nil, fmt.Errorf("enforce: the ICMP anchor %s did not read back from pf after loading", r.Anchor)
	}
	// The anchor holding the rules is not yet a refusal: pf evaluates an anchor only when the main
	// ruleset reaches it, through `anchor "com.apple/*"` (macOS's /etc/pf.conf carries it). Read
	// after the anchor, so both facts hold at the same moment. Without it the anchor is undone and
	// the caller is told the ICMP block is not in force, with why (ErrICMPNotReached).
	main, err := s.ops.MainRules()
	if err != nil {
		undo()
		return nil, &ICMPNotReachedError{Reach: PFRulesUnreadable, Cause: err}
	}
	if ok, why := MainRulesReach(main, pfAnchorParent); !ok {
		undo()
		return nil, &ICMPNotReachedError{Reach: why}
	}
	// Reached is not yet first: a translation rule with `pass`, or an anchor beside this one that pf
	// evaluates earlier, can still let an echo out. Those are read too, and refuse the claim.
	if why, err := echoPassedFirst(s.ops, pfAnchorParent, r.Anchor); why != PFReached {
		undo()
		return nil, &ICMPNotReachedError{Reach: why, Cause: err}
	}
	var once sync.Once
	return func() { once.Do(undo) }, nil
}

// ErrICMPNotReached is load's answer when the run's anchor loaded and read back but pf does not take
// every echo request to it: the main ruleset does not reach it, or something pf asks first can pass one. Nothing of the run's is left in pf. The run
// goes on, and says ICMP leaves from this host's address (DarwinEscapesFor).
var ErrICMPNotReached = errors.New("enforce: ICMP echo is not refused")

// ICMPNotReachedError is load's ErrICMPNotReached with what pf actually showed: errors.Is matches
// ErrICMPNotReached, Reach names the cause (never PFReached), and Cause is the read error when
// pf's rules could not be read at all. The message is the observation, then the remedy where one
// is known (PFReach.Advice).
type ICMPNotReachedError struct {
	Reach PFReach
	Cause error
}

func (e *ICMPNotReachedError) Error() string {
	msg := ErrICMPNotReached.Error() + ": " + e.Reach.String()
	if e.Cause != nil {
		msg += " (" + e.Cause.Error() + ")"
	}
	if a := e.Reach.Advice(); a != "" {
		msg += "; " + a
	}
	return msg
}

func (e *ICMPNotReachedError) Is(target error) bool { return target == ErrICMPNotReached }

func (e *ICMPNotReachedError) Unwrap() error { return e.Cause }

// ICMPReachOf is the PFReach an error from LoadICMPBlock carries: PFReached for nil, the observed
// cause for an ICMPNotReachedError, and PFRulesUnreadable for anything else, which is never read as
// reached.
func ICMPReachOf(err error) PFReach {
	if err == nil {
		return PFReached
	}
	var nr *ICMPNotReachedError
	if errors.As(err, &nr) && nr.Reach != PFReached {
		return nr.Reach
	}
	return PFRulesUnreadable
}

// ParseAnchors reads `pfctl -a <parent> -s Anchors`, one "<parent>/<name>" per line, into bare
// names under parent. An empty parent is the top level, whose names pfctl prints alone.
func ParseAnchors(out, parent string) []string {
	if parent != "" {
		parent += "/"
	}
	var names []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		name, ok := strings.CutPrefix(l, parent)
		if !ok || name == "" || strings.Contains(name, "/") {
			continue
		}
		names = append(names, name)
	}
	return names
}
