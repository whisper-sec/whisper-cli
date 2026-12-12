// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Package privilege is the one answer to "how much can this process reach", and the named
// questions every caller asks of it.
//
// A process holds one Reach. The questions differ on purpose, because the hazards differ:
//
//		                       None  AnyCaps  FileCaps  Root  WindowsElevated  LocalSystem
//		FollowsNoLinks          -      -        yes      yes        -               -
//		TrustedPathsForFiles    -      -        yes      yes       yes             yes
//		TrustedPathForTools     -     yes       yes      yes        -               -
//		BeyondUserReach         -     yes       yes      yes       yes             yes
//
//	  - FollowsNoLinks: walk paths without following a link a user could have planted (secfile's
//	    no-follow walk). A link is only dangerous to a process that reads or writes past its user's
//	    file permissions: root, or a Linux process holding a capability that overrides them.
//	  - TrustedPathsForFiles: take the trusted forms for files (secfile's trusted reads, the machine
//	    directories, the machine-file guard). The unix half is FollowsNoLinks; on Windows it is an
//	    elevated token or LocalSystem, which the Windows guard in secfile is for.
//	  - TrustedPathForTools: resolve system tools from the trusted PATH and verify who owns them
//	    (sysexec). Any effective capability counts, because exec hands capabilities on to the tool.
//	    Windows has no such lookup, so it is never true there.
//	  - BeyondUserReach: decline what only makes sense inside the user's own session, such as
//	    opening a browser or starting a GUI app. It is every reach but None: TrustedPathForTools on
//	    unix, and on Windows an elevated token or LocalSystem, since the browser an elevated
//	    shell would start is the one the user's own URL associations choose, run with the token's
//	    rights. It is a question of its own so a caller says which thing it is asking.
//
// One test seam sets the Reach (SetForTest), so a test models a process production can have, never
// "root for one package and a plain user for another".
package privilege

import (
	"fmt"
	"sync/atomic"
)

// Reach is how far this process reaches past its user's own permissions.
type Reach int

const (
	// None is an ordinary process: its user's reach and no more.
	None Reach = iota
	// AnyCaps is a Linux process that is not root and holds effective capabilities, none of which
	// overrides file permissions (CAP_NET_ADMIN alone, say).
	AnyCaps
	// FileCaps is a Linux process that is not root and holds CAP_DAC_OVERRIDE,
	// CAP_DAC_READ_SEARCH or CAP_FOWNER.
	FileCaps
	// Root is effective uid 0 on unix.
	Root
	// WindowsElevated is a Windows process with an elevated token.
	WindowsElevated
	// LocalSystem is a Windows process running as LocalSystem.
	LocalSystem
)

// String names the reach as a person would.
func (r Reach) String() string {
	switch r {
	case None:
		return "none"
	case AnyCaps:
		return "capabilities"
	case FileCaps:
		return "file capabilities"
	case Root:
		return "root"
	case WindowsElevated:
		return "elevated"
	case LocalSystem:
		return "LocalSystem"
	}
	return "unknown"
}

// FollowsNoLinks reports whether r walks paths without following links.
func (r Reach) FollowsNoLinks() bool { return r == Root || r == FileCaps }

// TrustedPathsForFiles reports whether r takes the trusted forms for files.
func (r Reach) TrustedPathsForFiles() bool {
	return r.FollowsNoLinks() || r == WindowsElevated || r == LocalSystem
}

// TrustedPathForTools reports whether r resolves system tools from the trusted PATH.
func (r Reach) TrustedPathForTools() bool { return r == Root || r == FileCaps || r == AnyCaps }

// BeyondUserReach reports whether r should decline what belongs in the user's own session.
func (r Reach) BeyondUserReach() bool {
	return r.TrustedPathForTools() || r == WindowsElevated || r == LocalSystem
}

// override is set only by SetForTest. Each value is a fresh pointer that is never written through.
var override atomic.Pointer[Reach]

// Current is this process's reach: the test seam's when one is set, else what the platform says
// (currentReach, per platform). On unix the effective uid is read on every call, so a process that
// drops root is judged by what it holds now; the capability set is read once (caps_linux.go). On
// Windows the token's user and elevation are read once, since neither changes for a process.
func Current() Reach {
	if o := override.Load(); o != nil {
		return *o
	}
	return currentReach()
}

// FollowsNoLinks is Current().FollowsNoLinks().
func FollowsNoLinks() bool { return Current().FollowsNoLinks() }

// TrustedPathsForFiles is Current().TrustedPathsForFiles().
func TrustedPathsForFiles() bool { return Current().TrustedPathsForFiles() }

// TrustedPathForTools is Current().TrustedPathForTools().
func TrustedPathForTools() bool { return Current().TrustedPathForTools() }

// BeyondUserReach is Current().BeyondUserReach().
func BeyondUserReach() bool { return Current().BeyondUserReach() }

// Cleanuper is the part of testing.TB SetForTest needs, so this package does not import testing
// into the production binary.
type Cleanuper interface{ Cleanup(func()) }

// SetForTest makes the process hold r, for every package, for the rest of the calling test. Never
// called from production code. Settings nest and must unwind in the order they were made, which
// Cleanup gives a test and its subtests; two parallel tests setting it would unwind out of order,
// and that panics rather than leave one test's reach standing for the rest of the binary.
//
// It refuses (panics on) a reach this platform cannot have (Root on Windows, an elevated
// or LocalSystem token on unix, capabilities anywhere but Linux). A test that set one would prove
// a branch production never takes, which is the "root for one package" the seam exists to stop.
func SetForTest(t Cleanuper, r Reach) {
	if !Possible(r) {
		panic(fmt.Sprintf("privilege.SetForTest(%s): no process on this platform can hold that reach", r))
	}
	p := &r
	saved := override.Swap(p)
	t.Cleanup(func() {
		if !override.CompareAndSwap(p, saved) {
			panic(fmt.Sprintf("privilege.SetForTest(%s) unwound out of order: parallel tests must not set the reach", r))
		}
	})
}

// Possible reports whether a process on this platform can hold r: what SetForTest accepts, and
// what a test that walks every reach should limit itself to.
func Possible(r Reach) bool {
	switch r {
	case None:
		return true
	case AnyCaps, FileCaps:
		return capsPossible
	case Root:
		return unixReach
	case WindowsElevated, LocalSystem:
		return windowsReach
	}
	return false
}

// classifyWindows is the Windows reach for a token: LocalSystem first (the service account, whether
// or not its token reads as elevated), then an elevated token.
func classifyWindows(localSystem, elevated bool) Reach {
	switch {
	case localSystem:
		return LocalSystem
	case elevated:
		return WindowsElevated
	}
	return None
}

// classifyUnix is the unix reach for an effective uid and an effective capability set.
func classifyUnix(euid int, caps uint64) Reach {
	switch {
	case euid == 0:
		return Root
	case caps&fileDACMask != 0:
		return FileCaps
	case caps != 0:
		return AnyCaps
	}
	return None
}
