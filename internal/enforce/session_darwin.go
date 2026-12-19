// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin

package enforce

import (
	"fmt"
	"os"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// session_darwin.go is the audit-session half of the macOS enforced run.
// The agent's flows are matched by the audit session id (asid) in their audit token: it is set
// once, before the agent exists, it is inherited by every descendant including one reparented
// to launchd, and changing it needs root, which the agent does not hold. Everything here is a
// raw syscall so the CLI stays CGO_ENABLED=0 like every other target. The struct layouts were
// read from the SDK's <bsm/audit.h> on macOS 26 (auditinfo_addr 48 bytes, asid at 36;
// auditpinfo_addr 56 bytes, asid at 40).

const (
	sysAuditon      = 351
	sysGetauditAddr = 357
	sysSetauditAddr = 358
	aGetpinfoAddr   = 28
	auAssignASID    = -1
)

type auMask struct{ success, failure uint32 }

type auTidAddr struct {
	port int32
	typ  uint32
	addr [4]uint32
}

type auditinfoAddr struct {
	auid   uint32
	mask   auMask
	termid auTidAddr
	asid   int32
	flags  uint64
}

type auditpinfoAddr struct {
	pid    int32
	auid   uint32
	mask   auMask
	termid auTidAddr
	asid   int32
	flags  uint64
}

func init() {
	if unsafe.Sizeof(auditinfoAddr{}) != 48 || unsafe.Offsetof(auditinfoAddr{}.asid) != 36 ||
		unsafe.Sizeof(auditpinfoAddr{}) != 56 || unsafe.Offsetof(auditpinfoAddr{}.asid) != 40 {
		panic("enforce: audit struct layout does not match <bsm/audit.h>")
	}
}

func getauditAddr() (auditinfoAddr, error) {
	var a auditinfoAddr
	_, _, e := unix.Syscall(sysGetauditAddr, uintptr(unsafe.Pointer(&a)), unsafe.Sizeof(a), 0)
	if e != 0 {
		return a, e
	}
	return a, nil
}

// CurrentASID is this process's audit session id.
func CurrentASID() (int32, error) {
	a, err := getauditAddr()
	return a.asid, err
}

// newAuditSession moves this process into a fresh audit session, keeping its audit user and
// terminal, and returns the new id. It needs root.
func newAuditSession() (int32, error) {
	a, err := getauditAddr()
	if err != nil {
		return 0, fmt.Errorf("enforce: reading the audit session: %w", err)
	}
	before := a.asid
	a.asid = auAssignASID
	if _, _, e := unix.Syscall(sysSetauditAddr, uintptr(unsafe.Pointer(&a)), unsafe.Sizeof(a), 0); e != 0 {
		return 0, fmt.Errorf("enforce: a fresh audit session was refused: %w", e)
	}
	got, err := CurrentASID()
	if err != nil {
		return 0, err
	}
	if got <= 0 || got == before {
		return 0, fmt.Errorf("enforce: the kernel did not assign a fresh audit session (still %d)", got)
	}
	return got, nil
}

// PidASID is another process's audit session id. It needs root. This is the BSM auditon
// syscall (A_GETPINFO_ADDR): deprecated in the SDK headers with the rest of BSM auditing, but the
// audit session it reads is not, and it was measured to agree with the extension's
// non-deprecated task_name_for_pid + TASK_AUDIT_TOKEN read on macOS 26 for user and system
// processes. The CLI is CGO_ENABLED=0, so a Mach call is not available here.
func PidASID(pid int) (int32, error) {
	p := auditpinfoAddr{pid: int32(pid)}
	if _, _, e := unix.Syscall(sysAuditon, aGetpinfoAddr, uintptr(unsafe.Pointer(&p)), unsafe.Sizeof(p)); e != 0 {
		return 0, e
	}
	return p.asid, nil
}

// SessionPids lists every live process in audit session asid.
func SessionPids(asid int32) ([]int, error) {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, fmt.Errorf("enforce: listing processes: %w", err)
	}
	var out []int
	for i := range procs {
		pid := int(procs[i].Proc.P_pid)
		if pid <= 1 {
			continue
		}
		if a, err := PidASID(pid); err == nil && a == asid {
			out = append(out, pid)
		}
	}
	return out, nil
}

// KillSession sends SIGKILL to every process in the session, repeating until none is left (a
// process can fork between the listing and the kill) or the rounds run out.
func KillSession(asid int32) int {
	if asid <= 0 {
		return 0
	}
	self := os.Getpid()
	killed := 0
	for round := 0; round < 20; round++ {
		pids, err := SessionPids(asid)
		if err != nil {
			return killed
		}
		n := 0
		for _, pid := range pids {
			if pid == self {
				continue
			}
			if syscall.Kill(pid, syscall.SIGKILL) == nil {
				n++
			}
		}
		killed += n
		if n == 0 {
			return killed
		}
	}
	return killed
}

// InsideEnforced is true in a process whose environment carries the enforced marks AND whose
// audit session is the one the marks name. Only the CLI's helper can put a process in that
// session, so a copied environment elsewhere is not believed; and even inside, `whisper ip`
// trusts the echo's observation, not this answer.
func InsideEnforced() bool {
	want, err := strconv.ParseInt(os.Getenv(ASIDEnv), 10, 32)
	if err != nil || want <= 0 || os.Getenv("WHISPER_ENFORCED_ADDR") == "" {
		return false
	}
	got, err := CurrentASID()
	return err == nil && int64(got) == want
}
