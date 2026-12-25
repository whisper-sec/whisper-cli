// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin

package enforce

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/whisper-sec/whisper-cli/internal/sysexec"
)

// pf_darwin.go is the real pf behind pfstate.go. pf is enabled by reference (`pfctl -E` returns a
// token, `pfctl -X` releases exactly that one), so a host that already runs pf keeps it, and one
// that did not is returned to off once the last run's reference is gone.
//
// The anchors are only evaluated when the main ruleset references them. macOS's /etc/pf.conf
// carries `anchor "com.apple/*"`, so each run's anchor is loaded as
// com.apple/whisper-enforce-<pid>-<start>, which that reference already reaches; no change to the
// system ruleset is made. The run reads the main ruleset back after loading and claims the refusal
// only when the reference is there (MainRulesReach) and neither a translation rule nor an anchor
// evaluated earlier can pass an echo (echoPassedFirst); on any other host it runs with ICMP stated as
// leaving from the host's address.
//
// What stays open: a `pfctl -F all`, or a reload of the main ruleset without the reference, by
// someone else during the run removes the refusal (the TCP and UDP steering does not live in pf).
// Every check is taken once, at the start. A run killed with SIGKILL, or
// ended by a fatal runtime error, leaves its anchor and its pf reference behind until the next
// enforced run starts or `whisper` next runs as root; both sweep (SweepICMPBlocks).

const pfctl = "/sbin/pfctl"

// pfStateDir holds one record per enforced run. Root's, and nobody else's.
const pfStateDir = "/var/run/whisper-enforce"

type darwinPF struct{}

func (darwinPF) Enable() (string, error) {
	out, err := sysexec.Command(pfctl, "-E").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("enforce: enabling pf failed: %s", strings.TrimSpace(string(out)))
	}
	token, ok := ParsePFToken(string(out))
	if !ok {
		return "", fmt.Errorf("enforce: pf gave no reference token")
	}
	return token, nil
}

func (darwinPF) Release(token string) { _ = sysexec.Command(pfctl, "-X", token).Run() }

func (darwinPF) Load(anchor, rules string) error {
	cmd := sysexec.Command(pfctl, "-a", pfAnchorParent+"/"+anchor, "-f", "-")
	cmd.Stdin = bytes.NewBufferString(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("enforce: loading the ICMP anchor failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (darwinPF) Flush(anchor string) {
	_ = sysexec.Command(pfctl, "-a", pfAnchorParent+"/"+anchor, "-F", "all").Run()
}

func (darwinPF) Anchors() ([]string, error) {
	out, err := sysexec.Command(pfctl, "-a", pfAnchorParent, "-s", "Anchors").Output()
	if err != nil {
		return nil, err
	}
	return ParseAnchors(string(out), pfAnchorParent), nil
}

func (darwinPF) MainRules() (string, error) {
	out, err := sysexec.Command(pfctl, "-s", "rules").Output()
	return string(out), err
}

func (darwinPF) AnchorRules(anchor string, nat bool) (string, error) {
	kind := "rules"
	if nat {
		kind = "nat"
	}
	return pfShow(anchor, kind)
}

func (darwinPF) AnchorsUnder(parent string) ([]string, error) {
	out, err := pfShow(parent, "Anchors")
	if err != nil {
		return nil, err
	}
	return ParseAnchors(out, parent), nil
}

// pfShow is `pfctl [-a anchor] -s kind`. pfctl can report a failed read on stderr and still exit 0,
// which would read as an anchor with no rules, so a line of its own there is an error too. The ALTQ
// notes it prints on every call do not carry its name.
func pfShow(anchor, kind string) (string, error) {
	args := []string{"-s", kind}
	if anchor != "" {
		args = append([]string{"-a", anchor}, args...)
	}
	cmd := sysexec.Command(pfctl, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if why := pfctlComplaint(stderr.String()); why != "" {
		return "", fmt.Errorf("enforce: reading pf's %s in anchor %q: %s", kind, anchor, why)
	}
	if err != nil {
		return "", fmt.Errorf("enforce: reading pf's %s in anchor %q: %w", kind, anchor, err)
	}
	return string(out), nil
}

func (darwinPF) Loaded(anchor string) bool {
	out, err := sysexec.Command(pfctl, "-a", pfAnchorParent+"/"+anchor, "-s", "rules").Output()
	return err == nil && rulesHoldICMPBlock(string(out))
}

// processStart is a live process's start time in microseconds, or false when there is no such
// process.
func processStart(pid int) (int64, bool) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || kp == nil || int(kp.Proc.P_pid) != pid {
		return 0, false
	}
	st := kp.Proc.P_starttime
	return int64(st.Sec)*1_000_000 + int64(st.Usec), true
}

// holderAlive is true while the process that wrote a record still runs. It fails safe: a holder
// is dead only when the kernel says the pid does not exist (ESRCH), or when it exists and its start
// time is readable and is another process's. A failed read of the start time (a transient ENOMEM or
// EINTR from sysctl) keeps the holder alive, because judging a live run dead would flush its anchor
// and release its pf reference, which can turn pf off under it.
func holderAlive(pid int, start int64) bool {
	if pid <= 0 {
		return false
	}
	if err := unix.Kill(pid, 0); err == unix.ESRCH {
		return false
	}
	got, ok := processStart(pid)
	return !ok || got == start
}

// stateDirSafe reports whether the record directory may be trusted: absent, or a real directory
// root owns that nobody else can read, write or enter. Anything else is never read or written.
func stateDirSafe() bool {
	var st syscall.Stat_t
	if err := syscall.Lstat(pfStateDir, &st); err != nil {
		return os.IsNotExist(err)
	}
	return st.Mode&syscall.S_IFMT == syscall.S_IFDIR && st.Uid == 0 && st.Mode&0o077 == 0
}

func darwinState() pfState {
	return pfState{dir: pfStateDir, ops: darwinPF{}, alive: holderAlive}
}

// LoadICMPBlock loads this run's own anchor, after sweeping up behind dead runs, and returns the
// release that undoes exactly this run's part. An error wrapping ErrICMPNotReached means the block
// is not in force and nothing of it is left in pf; the run may go on without claiming it.
func LoadICMPBlock() (release func(), err error) {
	if !stateDirSafe() {
		return nil, fmt.Errorf("enforce: %s is not a root-owned directory closed to everyone but root (mode 0700 or tighter)", pfStateDir)
	}
	pid := os.Getpid()
	start, ok := processStart(pid)
	if !ok {
		return nil, fmt.Errorf("enforce: could not read this process's start time")
	}
	return darwinState().load(pid, start)
}

// SweepICMPBlocks cleans up after enforced runs that ended without their teardown. With anchors it
// also lists pf's anchors, which costs a pfctl call; without, it reads only the record directory and
// runs pfctl only for a dead run it finds there. It does nothing unless the caller is root.
func SweepICMPBlocks(anchors bool) int {
	// privilege:ok the records and pf are root's; an ordinary invocation has nothing to sweep
	if os.Geteuid() != 0 || !stateDirSafe() {
		return 0
	}
	if !anchors {
		if ents, err := os.ReadDir(pfStateDir); err != nil || len(ents) == 0 {
			return 0
		}
	}
	return darwinState().sweep(anchors)
}
